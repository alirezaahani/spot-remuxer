#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h> 

#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libavutil/avutil.h>
#include <libavutil/mem.h>
#include <libavutil/channel_layout.h>

#define HEADER_SIZE 184
#define V3_VERSION_BYTE_OFFSET 0
#define V3_KEYSTREAM_DATA_OFFSET 25
#define V3_KEYSTREAM_DATA_SIZE 127
#define CHUNK_SIZE (1024 * 1024) 

int decrypt_file(const char* input_path, const char* output_path) {
    FILE *infile = fopen(input_path, "rb");
    if (!infile) {
        fprintf(stderr, "\n[!] FATAL ERROR: Input file not found at '%s'\n", input_path);
        return 1;
    }

    printf("[*] Reading %d-byte header from '%s'...\n", HEADER_SIZE, input_path);
    unsigned char header[HEADER_SIZE];
    size_t header_bytes_read = fread(header, 1, HEADER_SIZE, infile);
    if (header_bytes_read < HEADER_SIZE) {
        fprintf(stderr, "\n[!] FATAL ERROR: File is too small. Expected header of %d bytes, got %zu.\n", HEADER_SIZE, header_bytes_read);
        fclose(infile);
        return 1;
    }

    unsigned char version = header[V3_VERSION_BYTE_OFFSET];
    printf("[*] File format version detected: %u\n", version);

    unsigned char keystream_data[V3_KEYSTREAM_DATA_SIZE];

    if (version == 3) {
        printf("[*] Processing as Version 3 file.\n");
        memcpy(keystream_data, &header[V3_KEYSTREAM_DATA_OFFSET], V3_KEYSTREAM_DATA_SIZE);
        printf("[+] Successfully extracted %d-byte keystream from header.\n", V3_KEYSTREAM_DATA_SIZE);
    } else {
        fprintf(stderr, "\n[!] FATAL ERROR: File version %u is not supported by this tool.\n", version);
        fclose(infile);
        return 1;
    }

    FILE *outfile = fopen(output_path, "wb");
    if (!outfile) {
        fprintf(stderr, "\n[!] FATAL ERROR: Could not open output file '%s' for writing.\n", output_path);
        fclose(infile);
        return 1;
    }

    fseeko(infile, 0, SEEK_END);
    long long content_len = ftello(infile) - HEADER_SIZE;
    fseeko(infile, HEADER_SIZE, SEEK_SET); 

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

    long long processed_bytes = 0;
    size_t bytes_read;

    while ((bytes_read = fread(encrypted_chunk, 1, CHUNK_SIZE, infile)) > 0) {
        for (size_t i = 0; i < bytes_read; ++i) {
            long long current_pos = processed_bytes + i;
            unsigned char encrypted_byte = encrypted_chunk[i];
            unsigned char key_byte = keystream_data[current_pos % V3_KEYSTREAM_DATA_SIZE];

            int32_t pos_32 = (int32_t)current_pos;
            int64_t val = (int64_t)pos_32 * 0x828CBFBF;
            uint64_t term1 = ((uint64_t)val) >> 39;
            int64_t term2 = val >> 63; 
            uint64_t diff = (uint64_t)term1 - (uint64_t)term2;
            uint8_t prng_byte = (uint8_t)(pos_32 + diff * 5);

            decrypted_chunk[i] = encrypted_byte ^ key_byte ^ prng_byte;
        }

        fwrite(decrypted_chunk, 1, bytes_read, outfile);
        processed_bytes += bytes_read;

        double pct = content_len > 0 ? (double)processed_bytes / content_len * 100.0 : 100.0;
        printf("\r[+] %6.2f%% (%lld/%lld bytes)", pct, processed_bytes, content_len);
        fflush(stdout);
    }

    printf("\r[+] 100.00%% (%lld/%lld bytes)\n", content_len, content_len);
    printf("[*] Decryption complete. Processed %lld bytes.\n", processed_bytes);

    fclose(infile);
    fclose(outfile);
    free(encrypted_chunk);
    free(decrypted_chunk);

    printf("[+] Decrypted temporary file saved to '%s'\n", output_path);
    return 0;
}

#define AAC_SAMPLES_PER_FRAME 1024

typedef struct {
    uint32_t size;
    uint64_t pos;
    int stream_index;
} SpotEntry;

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

int mux_to_mp4(const char *inpath, const char *outpath) {
    int ret = 0;
    FILE *f = fopen(inpath, "rb");
    if (!f) {
        perror("FATAL ERROR: Could not open temporary decrypted file");
        return 1;
    }

    printf("[*] Reading stream information from decrypted data...\n");
    read_be32(f); 
    read_u8(f);   
    uint8_t video_present_flag = read_u8(f);
    int has_video = (video_present_flag != 0);
    read_be32(f); 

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

    uint32_t video_n_entries = 0;
    uint16_t video_width = 0, video_height = 0;
    uint8_t *video_extradata = NULL;
    uint16_t video_extradata_size = 0;
    if (has_video) {
        video_n_entries = read_be32(f);
        read_be16(f); 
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
        entries[i].stream_index = ((desc & 0x0f) == 0) ? 0 : 1; 
    }

    long data_start_offset = ftell(f);
    uint64_t pos_cursor = (uint64_t)data_start_offset;
    for (uint32_t i = 0; i < total_entries; ++i) {
        entries[i].pos = pos_cursor;
        pos_cursor += entries[i].size;
    }
    printf("[+] Parsed index table with %u total packets.\n", total_entries);

    AVFormatContext *out_ctx = NULL;
    if ((ret = avformat_alloc_output_context2(&out_ctx, NULL, "mp4", outpath)) < 0) {
        fprintf(stderr, "Failed to alloc output context: %s\n", av_err2str(ret)); return 1;
    }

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

    printf("[*] Remuxing packets into MP4 container...\n");
    int64_t audio_sample_clock = 0;
    for (uint32_t i = 0; i < total_entries; ++i) {
        SpotEntry *e = &entries[i];
        if (e->size <= 1) continue;

        int payload_size = e->size - 1;
        AVPacket *pkt = av_packet_alloc();
        av_new_packet(pkt, payload_size);

        fseeko(f, (off_t)e->pos, SEEK_SET);
        uint8_t first_byte = read_u8(f);
        if (fread(pkt->data, 1, payload_size, f) != (size_t)payload_size) {
            fprintf(stderr, "Failed to read payload for packet %u\n", i);
            av_packet_free(&pkt); break;
        }

        pkt->stream_index = e->stream_index;

        if (e->stream_index == 0) { 
            pkt->pts = pkt->dts = audio_sample_clock;
            audio_sample_clock += AAC_SAMPLES_PER_FRAME;
        } else { 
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

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input.spot> <output_file.mp4>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *input_file = argv[1];
    const char *output_file = argv[2];

    char temp_file[FILENAME_MAX];
    snprintf(temp_file, sizeof(temp_file), "%s.tmp.bin", output_file);

    printf("--- Converter ---\n");
    printf("Input:  %s\n", input_file);
    printf("Output: %s\n", output_file);
    printf("Temp:   %s\n\n", temp_file);

    printf("--- Step 1 of 2: Decrypting file ---\n");
    if (decrypt_file(input_file, temp_file) != 0) {
        fprintf(stderr, "\n[!] Decryption failed. Aborting.\n");
        remove(temp_file); 
        return EXIT_FAILURE;
    }
    printf("--- Decryption successful ---\n\n");

    printf("--- Step 2 of 2: Muxing to MP4 ---\n");
    if (mux_to_mp4(temp_file, output_file) != 0) {
        fprintf(stderr, "\n[!] Muxing failed. Aborting.\n");
        remove(temp_file);
        return EXIT_FAILURE;
    }
    printf("--- Muxing successful ---\n\n");

    printf("[*] Cleaning up temporary file: %s\n", temp_file);
    if (remove(temp_file) != 0) {
        perror("[!] Warning: Failed to delete temporary file");
    }

    printf("\n[+] All steps completed successfully.\n");
    printf("[+] Final output saved to: %s\n", output_file);

    return EXIT_SUCCESS;
}
