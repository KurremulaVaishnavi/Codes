#ifndef DIR_WALK_H
#define DIR_WALK_H

#include "rules.h"
#include <stdbool.h>

/**
 * Recursively scans a directory path (including all arbitrarily nested subfolders)
 * for malware rule files and parses them into the given MalwareCollection.
 *
 * @param dir_path Path to top-level rules directory
 * @param coll Destination MalwareCollection container
 * @return Number of rule files parsed successfully
 */
size_t scan_rules_directory(const char *dir_path, MalwareCollection *coll);

#endif // DIR_WALK_H
