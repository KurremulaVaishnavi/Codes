#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "rules.h"
#include "evaluator.h"
#include "dir_walk.h"

static uint8_t *read_entire_file(const char *filepath, size_t *out_size) {
    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        perror("Error opening file to scan");
        return NULL;
    }

    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (size < 0) {
        fclose(fp);
        return NULL;
    }

    uint8_t *buffer = (uint8_t *)malloc((size_t)size + 1);
    if (!buffer) {
        fclose(fp);
        return NULL;
    }

    size_t read_bytes = fread(buffer, 1, (size_t)size, fp);
    fclose(fp);

    buffer[read_bytes] = 0; // Null-terminate for safety
    *out_size = read_bytes;
    return buffer;
}

static void print_banner(void) {
    printf("=========================================================\n");
    printf("        RULES-BASED MALWARE DETECTION ENGINE IN C        \n");
    printf("=========================================================\n\n");
}

static void print_usage(const char *prog_name) {
    printf("Usage:\n");
    printf("  %s <target_file_to_scan> <rules_directory_path>\n\n", prog_name);
    printf("Example:\n");
    printf("  %s samples/test_infected.bin rules_db/\n", prog_name);
}

int main(int argc, char *argv[]) {
    print_banner();

    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    const char *target_file_path = argv[1];
    const char *rules_dir_path = argv[2];

    // 1. Read target file into binary memory buffer
    size_t file_size = 0;
    uint8_t *file_buffer = read_entire_file(target_file_path, &file_size);
    if (!file_buffer) {
        fprintf(stderr, "[-] Failed to read target file: %s\n", target_file_path);
        return 1;
    }

    printf("[+] Target File: %s\n", target_file_path);
    printf("[+] File Size  : %zu bytes\n", file_size);

    // 2. Load all malware definitions from rules directory recursively
    MalwareCollection *coll = create_malware_collection();
    size_t loaded_rules = scan_rules_directory(rules_dir_path, coll);

    printf("[+] Rules Directory: %s\n", rules_dir_path);
    printf("[+] Loaded Rules   : %zu malware rule files parsed (%zu definitions)\n\n", loaded_rules, coll->count);

    if (coll->count == 0) {
        printf("[!] Warning: No malware rules were loaded. Check rules directory path.\n");
        free(file_buffer);
        free_malware_collection(coll);
        return 1;
    }

    // 3. Perform scanning against loaded rules
    printf("---------------------------------------------------------\n");
    printf("                  SCANNING FILE DATA...                  \n");
    printf("---------------------------------------------------------\n");

    size_t detections_count = 0;

    for (size_t i = 0; i < coll->count; i++) {
        MalwareDefinition *def = &coll->defs[i];
        bool malware_detected = false;

        for (size_t r = 0; r < def->num_rules; r++) {
            const char *rule_expr = def->rules[r];
            if (evaluate_rule_expression(rule_expr, file_buffer, file_size)) {
                if (!malware_detected) {
                    detections_count++;
                    malware_detected = true;
                    printf("\n[!!!] MALWARE DETECTED: %s\n", def->name);
                    printf("      Note       : %s\n", def->note);
                    printf("      Rule File  : %s\n", def->filepath);
                    printf("      Trigger Rule: %s\n", rule_expr);
                } else {
                    printf("      Trigger Rule: %s\n", rule_expr);
                }
            }
        }
    }

    printf("\n---------------------------------------------------------\n");
    printf("                     SCAN SUMMARY                        \n");
    printf("---------------------------------------------------------\n");

    if (detections_count > 0) {
        printf("[RESULT] STATUS    : INFECTED!\n");
        printf("[RESULT] THREATS   : %zu malware signature match(es) found.\n", detections_count);
    } else {
        printf("[RESULT] STATUS    : CLEAN\n");
        printf("[RESULT] THREATS   : 0 threats detected. File appears safe.\n");
    }
    printf("=========================================================\n\n");

    // Cleanup
    free(file_buffer);
    free_malware_collection(coll);

    return 0;
}
