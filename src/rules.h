#ifndef RULES_H
#define RULES_H

#include <stddef.h>
#include <stdbool.h>

typedef struct {
    char *name;         // Section 1: Name of the malware
    char *note;         // Section 1: Descriptive note
    char **rules;       // Section 2: Array of detection rule strings
    size_t num_rules;
    char *filepath;     // Source .rule file path
} MalwareDefinition;

typedef struct {
    MalwareDefinition *defs;
    size_t count;
    size_t capacity;
} MalwareCollection;

/**
 * Initializes a MalwareCollection container.
 */
MalwareCollection *create_malware_collection(void);

/**
 * Frees all memory associated with a MalwareCollection.
 */
void free_malware_collection(MalwareCollection *coll);

/**
 * Parses a single malware definition file divided into [METADATA] and [RULES] sections.
 *
 * @param filepath Path to the .rule file
 * @param coll MalwareCollection to append the parsed definition to
 * @return true if file was successfully parsed, false otherwise
 */
bool parse_rule_file(const char *filepath, MalwareCollection *coll);

#endif // RULES_H
