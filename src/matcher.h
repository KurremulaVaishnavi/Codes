#ifndef MATCHER_H
#define MATCHER_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/**
 * Parses a hex pattern string (e.g., "4D 5A 90 00" or "4d5a9000")
 * and searches for the exact byte sequence within the target file buffer.
 *
 * @param buffer Raw file bytes
 * @param buf_len Length of raw file bytes
 * @param hex_pattern Space-separated or continuous hex string
 * @return true if pattern is found, false otherwise
 */
bool match_hex(const uint8_t *buffer, size_t buf_len, const char *hex_pattern);

/**
 * Searches for a binary regex pattern within the target file buffer.
 * Supports wildcards '.', character classes '[...]', quantifiers '*', '+', '?',
 * and hex byte escapes '\xHH' or escaped characters. Safe for binary buffers with \0.
 *
 * @param buffer Raw file bytes
 * @param buf_len Length of raw file bytes
 * @param regex_pattern Regex pattern string
 * @return true if matching sequence is found, false otherwise
 */
bool match_regex(const uint8_t *buffer, size_t buf_len, const char *regex_pattern);

#endif // MATCHER_H
