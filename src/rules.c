#include "rules.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#if defined(_WIN32) || defined(_WIN64)
  #define strdup_custom _strdup
  #define strnicmp_custom _strnicmp
#else
  #define strdup_custom strdup
  #define strnicmp_custom strncasecmp
#endif

MalwareCollection *create_malware_collection(void) {
    MalwareCollection *coll = (MalwareCollection *)malloc(sizeof(MalwareCollection));
    coll->capacity = 16;
    coll->count = 0;
    coll->defs = (MalwareDefinition *)malloc(sizeof(MalwareDefinition) * coll->capacity);
    return coll;
}

void free_malware_collection(MalwareCollection *coll) {
    if (!coll) return;
    for (size_t i = 0; i < coll->count; i++) {
        MalwareDefinition *def = &coll->defs[i];
        if (def->name) free(def->name);
        if (def->note) free(def->note);
        if (def->filepath) free(def->filepath);
        if (def->rules) {
            for (size_t r = 0; r < def->num_rules; r++) {
                if (def->rules[r]) free(def->rules[r]);
            }
            free(def->rules);
        }
    }
    free(coll->defs);
    free(coll);
}

static char *trim_whitespace(char *str) {
    while (*str && isspace((unsigned char)*str)) str++;
    if (!*str) return str;
    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }
    return str;
}

typedef enum {
    SEC_NONE,
    SEC_METADATA,
    SEC_RULES
} RuleSection;

bool parse_rule_file(const char *filepath, MalwareCollection *coll) {
    FILE *fp = fopen(filepath, "r");
    if (!fp) return false;

    MalwareDefinition def;
    memset(&def, 0, sizeof(MalwareDefinition));
    def.filepath = strdup_custom(filepath);
    def.name = strdup_custom("Unknown Malware");
    def.note = strdup_custom("No note provided.");

    size_t rules_cap = 8;
    def.rules = (char **)malloc(sizeof(char *) * rules_cap);
    def.num_rules = 0;

    RuleSection current_sec = SEC_NONE;
    char line_buf[1024];

    while (fgets(line_buf, sizeof(line_buf), fp)) {
        char *line = trim_whitespace(line_buf);

        // Skip blank lines and comments
        if (*line == '\0' || *line == '#' || (*line == '/' && *(line + 1) == '/')) {
            continue;
        }

        // Section header checks
        if (strnicmp_custom(line, "[METADATA]", 10) == 0 || strnicmp_custom(line, "[SECTION 1]", 11) == 0) {
            current_sec = SEC_METADATA;
            continue;
        }
        if (strnicmp_custom(line, "[RULES]", 7) == 0 || strnicmp_custom(line, "[SECTION 2]", 11) == 0) {
            current_sec = SEC_RULES;
            continue;
        }

        if (current_sec == SEC_METADATA) {
            if (strnicmp_custom(line, "NAME:", 5) == 0) {
                char *val = trim_whitespace(line + 5);
                free(def.name);
                def.name = strdup_custom(val);
            } else if (strnicmp_custom(line, "NOTE:", 5) == 0 || strnicmp_custom(line, "DESCRIPTION:", 12) == 0) {
                char *val = trim_whitespace(line + (strnicmp_custom(line, "NOTE:", 5) == 0 ? 5 : 12));
                free(def.note);
                def.note = strdup_custom(val);
            }
        } else if (current_sec == SEC_RULES) {
            if (def.num_rules >= rules_cap) {
                rules_cap *= 2;
                def.rules = (char **)realloc(def.rules, sizeof(char *) * rules_cap);
            }
            def.rules[def.num_rules++] = strdup_custom(line);
        }
    }

    fclose(fp);

    // If rules were parsed, add definition to collection
    if (def.num_rules > 0 || current_sec != SEC_NONE) {
        if (coll->count >= coll->capacity) {
            coll->capacity *= 2;
            coll->defs = (MalwareDefinition *)realloc(coll->defs, sizeof(MalwareDefinition) * coll->capacity);
        }
        coll->defs[coll->count++] = def;
        return true;
    }

    // Cleanup if invalid rule file
    free(def.name);
    free(def.note);
    free(def.filepath);
    free(def.rules);
    return false;
}
