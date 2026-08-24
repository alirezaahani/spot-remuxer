/**
 * @brief A C tool to decrypt and remux SpotPlayer media files into MP4.
 *
 * Supports spot file format versions 1, 2, and 3.
 * Batch mode: run with no arguments to convert all *.spot files in current dir.
 *
 * Decryption logic based on reverse engineering of libSpotPlayer_x86.so
 * (Decoder::Read / Decoder::START):
 *
 *   v1: header 184 bytes, 127-byte key at offset 25
 *       31-byte key  = metadata[0:31]            (metadata from player share data)
 *   v2: header 186 bytes, 127-byte key at offset 27
 *       31-byte key  = metadata[0:31] ^ SHA256(key127)[0:31]
 *   v3: header 184 bytes, 127-byte key at offset 25
 *       no 31-byte key (single-key stream cipher)
 *
 *   decrypted[pos] = encrypted[pos] ^ key127[pos % 127] ^ key31[pos % 31]
 *                    ^ (pos + (pos/5)*5)
 *
 * The (pos + pos/5*5) term is the player's PRNG byte, computed via
 * signed division by 5 (magic 0x828CBFBF).
 *
 * Versions 1 and 2 require the player's metadata blob (the "u" parameter of
 * the share URL: https://app.spotcdn.ir/?p=..&v=..&u=..) passed with --meta.
 * Version 3 works standalone.
 *
 * How to compile (requires FFmpeg development libraries):
 *   gcc -o spot_converter spot_converter.c -O2 -Wall $(pkg-config --cflags --libs libavformat libavcodec libavutil)
 *
 * How to run:
 *   ./spot_converter                     (batch mode: convert all .spot files)
 *   ./spot_converter <encrypted_file.spot> <output_file.mp4>
 *   ./spot_converter --meta <metadata.bin> <encrypted_file.spot> <output_file.mp4>
 * 
 * Deps:
 * libavformat-dev: 7:6.1.1-3ubuntu5
 * libavcodec-dev: 7:6.1.1-3ubuntu5
 * libavutil-dev: 7:6.1.1-3ubuntu5
 */

// Standard headers first
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>

// Platform‑specific 64‑bit file I/O – define after stdio.h to avoid conflicts
#if defined(_WIN32) || defined(_WIN64)
    #define fseeko _fseeki64
    #define ftello _ftelli64
#else
    #if !defined(_POSIX_C_SOURCE)
        #define _POSIX_C_SOURCE 200809L
    #endif
#endif

// For directory scanning
#include <dirent.h>
#include <sys/stat.h>

// FFmpeg headers
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libavutil/avutil.h>
#include <libavutil/mem.h>
#include <libavutil/sha.h>
#include <libavutil/channel_layout.h>

// =============================================================================
// --- SECTION 1: DECRYPTER LOGIC ---
// =============================================================================

#define KEY127_SIZE     127
#define KEY31_SIZE      31

// Per-version layout (from Decoder::START key extraction + base-offset table):
//   version byte (header[0]) selects the mode; key offsets and header size
//   vary. The base-offset table found in the binary: mode 0 -> 186, 1 -> 184,
//   2 -> 186, 3 -> 184 (modes 1-3 = versions 1-3).
#define V1_HEADER_SIZE   184
#define V1_KEY127_OFFSET 25
#define V2_HEADER_SIZE   186
#define V2_KEY127_OFFSET 27
#define V3_HEADER_SIZE   184
#define V3_KEY127_OFFSET 25

#define CHUNK_SIZE (1024 * 1024) // 1 MB

/**
 * @brief Player PRNG byte: (pos + pos/5*5) as computed in Decoder::Read.
 * The magic 0x828CBFBF is the signed-division-by-5 multiplier; the shift
 * sequence implements pos/5. Equivalent to: pos - (pos % 5) + pos.
 */
static uint8_t prng_byte(int32_t pos)
{
    int64_t val = (int64_t)pos * 0x828CBFBF;
    uint64_t term1 = ((uint64_t)val) >> 39;   // floor(pos/5) for pos>=0
    int64_t term2 = val >> 63;                // 0 or -1 (sign)
    uint64_t diff = (uint64_t)term1 - (uint64_t)term2;
    return (uint8_t)(pos + diff * 5);
}

/**
 * @brief SHA-256 digest of data[0:len] using libavutil.
 * @return 0 on success, -1 if the digest could not be computed.
 */
static int sha256_digest(const uint8_t *data, size_t len, uint8_t out[32])
{
    struct AVSHA *sha = av_sha_alloc();
    if (!sha)
        return -1;
    av_sha_init(sha, 256);
    av_sha_update(sha, data, (unsigned int)len);
    av_sha_final(sha, out);
    av_free(sha);
    return 0;
}

/**
 * @brief Reads the 31-byte metadata key from a --meta file.
 * Uses the first 31 bytes of the file; shorter files yield a zero-padded key.
 */
static int load_meta_key(const char *meta_path, uint8_t key31[KEY31_SIZE])
{
    FILE *f = fopen(meta_path, "rb");
    if (!f) {
        fprintf(stderr, "[!] Could not open metadata file '%s'\n", meta_path);
        return 1;
    }
    size_t n = fread(key31, 1, KEY31_SIZE, f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "[!] Metadata file '%s' is empty\n", meta_path);
        return 1;
    }
    if (n < KEY31_SIZE)
        printf("[*] Metadata shorter than %d bytes (%zu); zero-padding key.\n",
               KEY31_SIZE, n);
    return 0;
}

/**
 * @brief Decrypts a .spot file of any supported version.
 * @param input_path  Path to the encrypted .spot file.
 * @param output_path Path to write the decrypted binary data.
 * @param meta_path   Optional metadata blob for v1/v2 (NULL for v3).
 * @return 0 on success, non-zero on failure.
 */
int decrypt_file(const char *input_path, const char *output_path, const char *meta_path)
{
    printf("[*] --- SpotPlayer Media Decrypter ---\n");

    FILE *infile = fopen(input_path, "rb");
    if (!infile) {
        fprintf(stderr, "\n[!] FATAL ERROR: Input file not found at '%s'\n", input_path);
        return 1;
    }

    // --- Read Version Byte and Extract Keystream ---
    unsigned char version = fgetc(infile);
    if (version == EOF) {
        fprintf(stderr, "\n[!] FATAL ERROR: File is empty.\n");
        fclose(infile);
        return 1;
    }
    printf("[*] File format version detected: %u\n", version);

    int header_size, key127_offset;
    int use_key31 = 0; // v1/v2 use the 31-byte key, v3 does not
    uint8_t key127[KEY127_SIZE];
    uint8_t key31[KEY31_SIZE] = {0};

    switch (version) {
    case 1:
        header_size    = V1_HEADER_SIZE;
        key127_offset  = V1_KEY127_OFFSET;
        use_key31      = 1;
        break;
    case 2:
        header_size    = V2_HEADER_SIZE;
        key127_offset  = V2_KEY127_OFFSET;
        use_key31      = 1;
        break;
    case 3:
        header_size    = V3_HEADER_SIZE;
        key127_offset  = V3_KEY127_OFFSET;
        break;
    default:
        fprintf(stderr, "\n[!] FATAL ERROR: File version %u is not supported.\n", version);
        fclose(infile);
        return 1;
    }

    // Read the rest of the header (we already consumed byte 0)
    unsigned char header[V2_HEADER_SIZE];
    header[0] = version;
    size_t header_bytes_read = fread(header + 1, 1, header_size - 1, infile);
    if (header_bytes_read < (size_t)(header_size - 1)) {
        fprintf(stderr, "\n[!] FATAL ERROR: File is too small. Expected header of %d bytes.\n",
                header_size);
        fclose(infile);
        return 1;
    }

    memcpy(key127, header + key127_offset, KEY127_SIZE);

    if (use_key31) {
        if (!meta_path) {
            fprintf(stderr,
                    "\n[!] Version %u files require the player metadata blob.\n"
                    "    Pass it with: --meta <metadata.bin>\n"
                    "    (The metadata is the 'u' parameter of the share URL,\n"
                    "     e.g. https://app.spotcdn.ir/?p=..&v=..&u=..)\n",
                    version);
            fclose(infile);
            return 1;
        }
        if (load_meta_key(meta_path, key31) != 0) {
            fclose(infile);
            return 1;
        }
        if (version == 2) {
            // v2: key31 = metadata[0:31] ^ SHA256(key127)[0:31]
            uint8_t digest[32];
            if (sha256_digest(key127, KEY127_SIZE, digest) != 0) {
                fprintf(stderr, "\n[!] FATAL ERROR: SHA-256 unavailable (libavutil built without it?).\n");
                fclose(infile);
                return 1;
            }
            for (int i = 0; i < KEY31_SIZE; i++)
                key31[i] ^= digest[i];
            printf("[*] v2: derived 31-byte key = meta[0:31] ^ SHA256(key127)[0:31]\n");
        } else {
            printf("[*] v1: using 31-byte key = meta[0:31]\n");
        }
    } else {
        printf("[*] v3: single 127-byte key, no 31-byte key.\n");
    }

    // --- Prepare for Decryption ---
    FILE *outfile = fopen(output_path, "wb");
    if (!outfile) {
        fprintf(stderr, "\n[!] FATAL ERROR: Could not open output file '%s' for writing.\n", output_path);
        fclose(infile);
        return 1;
    }

    // Get total content length for progress reporting
    fseeko(infile, 0, SEEK_END);
    long long content_len = ftello(infile) - header_size;
    fseeko(infile, header_size, SEEK_SET); // Seek to start of encrypted content

    if (content_len < 0) content_len = 0;

    printf("[*] Starting decryption of %lld bytes of file content...\n", content_len);

    unsigned char *encrypted_chunk = (unsigned char*)malloc(CHUNK_SIZE);
    unsigned char *decrypted_chunk = (unsigned char*)malloc(CHUNK_SIZE);
    if (!encrypted_chunk || !decrypted_chunk) {
        fprintf(stderr, "\n[!] FATAL ERROR: Failed to allocate memory for processing chunks.\n");
        fclose(infile);
        fclose(outfile);
        free(encrypted_chunk);
        free(decrypted_chunk);
        return 1;
    }

    // --- Decryption Loop ---
    long long processed_bytes = 0;
    size_t bytes_read;

    while ((bytes_read = fread(encrypted_chunk, 1, CHUNK_SIZE, infile)) > 0) {
        for (size_t i = 0; i < bytes_read; ++i) {
            long long current_pos = processed_bytes + i;
            uint8_t encrypted_byte = encrypted_chunk[i];
            uint8_t decrypted_byte = encrypted_byte ^ key127[current_pos % KEY127_SIZE];
            if (use_key31)
                decrypted_byte ^= key31[current_pos % KEY31_SIZE];
            decrypted_byte ^= prng_byte((int32_t)current_pos);
            decrypted_chunk[i] = decrypted_byte;
        }

        fwrite(decrypted_chunk, 1, bytes_read, outfile);
        processed_bytes += bytes_read;

        // Progress indicator
        double pct = content_len > 0 ? (double)processed_bytes / content_len * 100.0 : 100.0;
        printf("\r[+] %6.2f%% (%lld/%lld bytes)", pct, processed_bytes, content_len);
        fflush(stdout);
    }

    printf("\r[+] 100.00%% (%lld/%lld bytes)\n", content_len, content_len);
    printf("[*] Decryption complete. Processed %lld bytes.\n", processed_bytes);

    // --- Cleanup ---
    fclose(infile);
    fclose(outfile);
    free(encrypted_chunk);
    free(decrypted_chunk);

    printf("[+] Decrypted temporary file saved to '%s'\n", output_path);
    return 0;
}


// =============================================================================
// --- SECTION 2: DEMUXER/MUXER LOGIC (version-independent) ---
// =============================================================================

#define AAC_SAMPLES_PER_FRAME 1024

typedef struct {
    uint32_t size;
    uint64_t pos;
    int stream_index;
} SpotEntry;

// Helper functions to read big-endian values from a file stream
static uint8_t read_u8(FILE *f) {
    int c = fgetc(f);
    if (c == EOF) { fprintf(stderr, "Unexpected EOF reading u8\n"); exit(1); }
    return (uint8_t)c;
}

static uint16_t read_be16(FILE *f) {
    uint8_t b0 = read_u8(f); uint8_t b1 = read_u8(f);
    return (uint16_t)((b0 << 8) | b1);
}

static uint32_t read_be24(FILE *f) {
    uint8_t b0 = read_u8(f); uint8_t b1 = read_u8(f); uint8_t b2 = read_u8(f);
    return (uint32_t)((b0 << 16) | (b1 << 8) | b2);
}

static uint32_t read_be32(FILE *f) {
    uint8_t b0 = read_u8(f); uint8_t b1 = read_u8(f); uint8_t b2 = read_u8(f); uint8_t b3 = read_u8(f);
    return ((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) | ((uint32_t)b2 << 8) | (uint32_t)b3;
}

/**
 * @brief Reads a decrypted spot file and remuxes its streams into an MP4 container.
 * @param inpath Path to the decrypted binary file.
 * @param outpath Path for the final MP4 output file.
 * @return 0 on success, non-zero on failure.
 */
int mux_to_mp4(const char *inpath, const char *outpath) {
    int ret = 0;
    FILE *f = fopen(inpath, "rb");
    if (!f) {
        perror("FATAL ERROR: Could not open temporary decrypted file");
        return 1;
    }

    // --- Parse Decrypted Header ---
    printf("[*] Reading stream information from decrypted data...\n");
    read_be32(f); // Magic
    read_u8(f);   // Flag
    uint8_t video_present_flag = read_u8(f);
    int has_video = (video_present_flag != 0);
    read_be32(f); // Unreliable duration, ignore it.

    // Audio Stream Info
    uint32_t audio_n_entries = read_be32(f);
    uint16_t audio_format = read_be16(f);
    uint16_t audio_extradata_size = read_be16(f);
    uint8_t *audio_extradata = NULL;
    if (audio_extradata_size) {
        audio_extradata = av_malloc(audio_extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
        if (!audio_extradata || fread(audio_extradata, 1, audio_extradata_size, f) != audio_extradata_size) {
             fprintf(stderr, "Failed to read audio extradata\n"); fclose(f); return 1;
        }
    }
    uint16_t audio_channels = read_be16(f);
    uint16_t audio_samplerate = read_be16(f);
    if (audio_samplerate == 0) {
        fprintf(stderr, "Error: Audio sample rate is zero. Cannot proceed.\n");
        fclose(f); return 1;
    }

    // Video Stream Info (optional)
    uint32_t video_n_entries = 0;
    uint16_t video_width = 0, video_height = 0;
    uint8_t *video_extradata = NULL;
    uint16_t video_extradata_size = 0;
    if (has_video) {
        video_n_entries = read_be32(f);
        read_be16(f); // video_format, unused
        video_extradata_size = read_be16(f);
        if (video_extradata_size) {
            video_extradata = av_malloc(video_extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
            if (!video_extradata || fread(video_extradata, 1, video_extradata_size, f) != video_extradata_size) {
                 fprintf(stderr, "Failed to read video extradata\n"); fclose(f); return 1;
            }
        }
        video_width = read_be16(f);
        video_height = read_be16(f);
        printf("[+] Found Audio Stream (%u Hz, %u ch) and Video Stream (%ux%u).\n", audio_samplerate, audio_channels, video_width, video_height);
    } else {
        printf("[+] Found Audio-only Stream (%u Hz, %u ch).\n", audio_samplerate, audio_channels);
    }
    
    // --- Parse Index Table ---
    uint32_t total_entries = audio_n_entries + video_n_entries;
    SpotEntry *entries = av_malloc_array(total_entries, sizeof(SpotEntry));
    if (!entries) {
        fprintf(stderr, "Failed to allocate memory for index entries\n");
        fclose(f); return 1;
    }
    for (uint32_t i = 0; i < total_entries; ++i) {
        uint8_t desc = read_u8(f);
        uint8_t size_type = desc >> 4;
        if (size_type == 3) entries[i].size = read_be24(f);
        else if (size_type == 2) entries[i].size = read_be16(f);
        else if (size_type == 1) entries[i].size = read_u8(f);
        else entries[i].size = read_be32(f);
        entries[i].stream_index = ((desc & 0x0f) == 0) ? 0 : 1; // 0 for audio, 1 for video
    }
    
    long data_start_offset = ftell(f);   // use ftell, it's fine for position within file
    uint64_t pos_cursor = (uint64_t)data_start_offset;
    for (uint32_t i = 0; i < total_entries; ++i) {
        entries[i].pos = pos_cursor;
        pos_cursor += entries[i].size;
    }
    printf("[+] Parsed index table with %u total packets.\n", total_entries);

    // --- Setup FFmpeg Muxer ---
    AVFormatContext *out_ctx = NULL;
    if ((ret = avformat_alloc_output_context2(&out_ctx, NULL, "mp4", outpath)) < 0) {
        fprintf(stderr, "Failed to alloc output context: %s\n", av_err2str(ret)); return 1;
    }

    // Add Audio Stream to Muxer
    AVStream *audio_st = avformat_new_stream(out_ctx, NULL);
    audio_st->time_base = (AVRational){1, audio_samplerate};
    audio_st->codecpar->codec_type = AVMEDIA_TYPE_AUDIO;
    audio_st->codecpar->codec_id = AV_CODEC_ID_AAC;
    audio_st->codecpar->codec_tag = MKTAG('m', 'p', '4', 'a');
    audio_st->codecpar->format = audio_format;
    audio_st->codecpar->sample_rate = audio_samplerate;
    audio_st->codecpar->frame_size = AAC_SAMPLES_PER_FRAME;
    if (audio_extradata) {
        audio_st->codecpar->extradata = av_malloc(audio_extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
        audio_st->codecpar->extradata_size = audio_extradata_size;
        memcpy(audio_st->codecpar->extradata, audio_extradata, audio_extradata_size);
    }
    AVChannelLayout ch_layout = {0};
    av_channel_layout_default(&ch_layout, audio_channels);
    av_channel_layout_copy(&audio_st->codecpar->ch_layout, &ch_layout);
    av_channel_layout_uninit(&ch_layout);

    // Add Video Stream to Muxer (if present)
    AVStream *video_st = NULL;
    if (has_video) {
        video_st = avformat_new_stream(out_ctx, NULL);
        video_st->time_base = (AVRational){1, 90000};
        video_st->codecpar->codec_type = AVMEDIA_TYPE_VIDEO;
        video_st->codecpar->codec_id = AV_CODEC_ID_H264;
        video_st->codecpar->width = video_width;
        video_st->codecpar->height = video_height;
        if (video_extradata) {
            video_st->codecpar->extradata = av_malloc(video_extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
            video_st->codecpar->extradata_size = video_extradata_size;
            memcpy(video_st->codecpar->extradata, video_extradata, video_extradata_size);
        }
    }

    if (!(out_ctx->oformat->flags & AVFMT_NOFILE)) {
        if ((ret = avio_open(&out_ctx->pb, outpath, AVIO_FLAG_WRITE)) < 0) {
            fprintf(stderr, "Could not open output file '%s': %s\n", outpath, av_err2str(ret)); return 1;
        }
    }

    if ((ret = avformat_write_header(out_ctx, NULL)) < 0) {
        fprintf(stderr, "Error writing MP4 header: %s\n", av_err2str(ret)); return 1;
    }

    // --- Read Payloads and Write Packets ---
    printf("[*] Remuxing packets into MP4 container...\n");
    int64_t audio_sample_clock = 0;
    for (uint32_t i = 0; i < total_entries; ++i) {
        SpotEntry *e = &entries[i];
        if (e->size <= 1) continue;

        int payload_size = e->size - 1;
        AVPacket *pkt = av_packet_alloc();
        av_new_packet(pkt, payload_size);

        fseeko(f, (long long)e->pos, SEEK_SET);   // use 64-bit seek
        uint8_t first_byte = read_u8(f);
        if (fread(pkt->data, 1, payload_size, f) != (size_t)payload_size) {
            fprintf(stderr, "Failed to read payload for packet %u\n", i);
            av_packet_free(&pkt); break;
        }

        pkt->stream_index = e->stream_index;
        
        if (e->stream_index == 0) { // Audio
            pkt->pts = pkt->dts = audio_sample_clock;
            audio_sample_clock += AAC_SAMPLES_PER_FRAME;
        } else { // Video
            pkt->pts = pkt->dts = av_rescale_q(audio_sample_clock, audio_st->time_base, video_st->time_base);
        }

        if (first_byte & 0x01) {
            pkt->flags |= AV_PKT_FLAG_KEY;
        }
        
        if ((ret = av_interleaved_write_frame(out_ctx, pkt)) < 0) {
            fprintf(stderr, "Error writing packet %u: %s\n", i, av_err2str(ret));
            av_packet_free(&pkt); break;
        }
        av_packet_free(&pkt);
    }

    // --- Finalize and Cleanup ---
    av_write_trailer(out_ctx);
    if (out_ctx->pb) avio_close(out_ctx->pb);
    avformat_free_context(out_ctx);
    av_free(audio_extradata);
    av_free(video_extradata);
    av_free(entries);
    fclose(f);

    double final_duration_sec = (double)audio_sample_clock / audio_samplerate;
    printf("[+] Done. Wrote '%s' with a calculated duration of ~%.2f seconds.\n", outpath, final_duration_sec);
    return 0;
}


// =============================================================================
// --- SECTION 3: BATCH CONVERSION ---
// =============================================================================

/**
 * @brief Check if a file exists.
 */
static int file_exists(const char *path) {
    struct stat st;
    return (stat(path, &st) == 0);
}

/**
 * @brief Batch convert all .spot files in the current directory.
 * @return 0 on success (even if some files failed), non-zero only on fatal error.
 */
int batch_convert(void) {
    DIR *dir;
    struct dirent *ent;
    int success_count = 0, failure_count = 0, total_files = 0;
    char input_path[1024], output_path[1024], temp_path[1024];
    struct stat st;

    dir = opendir(".");
    if (!dir) {
        perror("Failed to open current directory");
        return 1;
    }

    printf("\n--- Batch Conversion Mode ---\n");
    printf("Scanning for .spot files...\n");

    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        size_t len = strlen(name);

        // Skip anything that isn't a regular file
        if (stat(name, &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        // Check extension
        if (len < 5 || strcmp(name + len - 5, ".spot") != 0)
            continue;

        total_files++;
        snprintf(input_path, sizeof(input_path), "%s", name);
        snprintf(output_path, sizeof(output_path), "%.*s.mp4", (int)(len - 5), name);
        snprintf(temp_path, sizeof(temp_path), "%s.tmp.bin", output_path);

        printf("\n--- Processing [%d/%d]: %s ---\n", total_files, total_files, input_path);

        if (file_exists(output_path)) {
            printf("[WARNING] Output file '%s' already exists. Skipping.\n", output_path);
            failure_count++;
            continue;
        }

        int ret = decrypt_file(input_path, temp_path, NULL);
        if (ret != 0) {
            fprintf(stderr, "[ERROR] Decryption failed for '%s'.\n", input_path);
            failure_count++;
            continue;
        }

        ret = mux_to_mp4(temp_path, output_path);
        if (ret != 0) {
            fprintf(stderr, "[ERROR] Muxing failed for '%s'.\n", input_path);
            failure_count++;
            remove(temp_path);
            continue;
        }

        remove(temp_path);
        printf("[SUCCESS] Converted '%s' -> '%s'\n", input_path, output_path);
        success_count++;
    }

    closedir(dir);

    printf("\n--- Batch Conversion Summary ---\n");
    printf("Total files found: %d\n", total_files);
    printf("Successfully converted: %d\n", success_count);
    printf("Failed or skipped:    %d\n", failure_count);
    printf("---------------------------------\n");

    return (failure_count > 0) ? 1 : 0;
}


// =============================================================================
// --- SECTION 4: MAIN ORCHESTRATOR ---
// =============================================================================

int main(int argc, char *argv[]) {
    // Batch mode: no arguments
    if (argc == 1) {
        return batch_convert();
    }

    const char *meta_path = NULL;
    int argi = 1;

    if (argc >= 3 && strcmp(argv[1], "--meta") == 0) {
        if (argc < 4) {
            fprintf(stderr, "Usage: %s [--meta <metadata.bin>] <encrypted_input.spot> <output_file.mp4>\n", argv[0]);
            return EXIT_FAILURE;
        }
        meta_path = argv[2];
        argi = 3;
    }

    if (argc - argi != 2) {
        fprintf(stderr, "Usage: %s [--meta <metadata.bin>] <encrypted_input.spot> <output_file.mp4>\n", argv[0]);
        fprintf(stderr, "   or: %s                    (batch mode: convert all .spot files)\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *input_file = argv[argi];
    const char *output_file = argv[argi + 1];

    char temp_file[FILENAME_MAX];
    snprintf(temp_file, sizeof(temp_file), "%s.tmp.bin", output_file);

    printf("--- SpotPlayer Converter ---\n");
    printf("Input:  %s\n", input_file);
    printf("Output: %s\n", output_file);
    if (meta_path) printf("Meta:   %s\n", meta_path);
    printf("Temp:   %s\n\n", temp_file);

    // --- Step 1: Decryption ---
    printf("--- Step 1 of 2: Decrypting file ---\n");
    if (decrypt_file(input_file, temp_file, meta_path) != 0) {
        fprintf(stderr, "\n[!] Decryption failed. Aborting.\n");
        remove(temp_file);
        return EXIT_FAILURE;
    }
    printf("--- Decryption successful ---\n\n");

    // --- Step 2: Muxing ---
    printf("--- Step 2 of 2: Muxing to MP4 ---\n");
    if (mux_to_mp4(temp_file, output_file) != 0) {
        fprintf(stderr, "\n[!] Muxing failed. Aborting.\n");
        remove(temp_file);
        return EXIT_FAILURE;
    }
    printf("--- Muxing successful ---\n\n");

    // --- Step 3: Cleanup ---
    printf("[*] Cleaning up temporary file: %s\n", temp_file);
    if (remove(temp_file) != 0) {
        perror("[!] Warning: Failed to delete temporary file");
    }

    printf("\n[+] All steps completed successfully.\n");
    printf("[+] Final output saved to: %s\n", output_file);

    return EXIT_SUCCESS;
}
