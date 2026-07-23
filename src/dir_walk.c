#include "dir_walk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) || defined(_WIN64)
  #include <windows.h>
#else
  #include <dirent.h>
  #include <sys/stat.h>
#endif

#if defined(_WIN32) || defined(_WIN64)

static size_t walk_dir_recursive(const char *dir_path, MalwareCollection *coll) {
    size_t parsed_count = 0;
    char search_path[MAX_PATH];
    snprintf(search_path, sizeof(search_path), "%s\\*", dir_path);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(search_path, &findData);

    if (hFind == INVALID_HANDLE_VALUE) {
        return 0;
    }

    do {
        if (strcmp(findData.cFileName, ".") == 0 || strcmp(findData.cFileName, "..") == 0) {
            continue;
        }

        char full_path[MAX_PATH];
        snprintf(full_path, sizeof(full_path), "%s\\%s", dir_path, findData.cFileName);

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            // Recurse into subfolder
            parsed_count += walk_dir_recursive(full_path, coll);
        } else {
            // Process rule file
            if (parse_rule_file(full_path, coll)) {
                parsed_count++;
            }
        }
    } while (FindNextFileA(hFind, &findData));

    FindClose(hFind);
    return parsed_count;
}

#else

static size_t walk_dir_recursive(const char *dir_path, MalwareCollection *coll) {
    size_t parsed_count = 0;
    DIR *dir = opendir(dir_path);
    if (!dir) return 0;

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[1024];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);

        struct stat st;
        if (stat(full_path, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                // Recurse into subfolder
                parsed_count += walk_dir_recursive(full_path, coll);
            } else if (S_ISREG(st.st_mode)) {
                // Process rule file
                if (parse_rule_file(full_path, coll)) {
                    parsed_count++;
                }
            }
        }
    }

    closedir(dir);
    return parsed_count;
}

#endif

size_t scan_rules_directory(const char *dir_path, MalwareCollection *coll) {
    if (!dir_path || !coll) return 0;
    return walk_dir_recursive(dir_path, coll);
}
