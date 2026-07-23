#include "matcher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* --- Hex Pattern Matching --- */

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool match_hex(const uint8_t *buffer, size_t buf_len, const char *hex_pattern) {
    if (!buffer || !hex_pattern) return false;

    // Parse hex pattern into byte array
    size_t pattern_cap = 256;
    uint8_t *bytes = (uint8_t *)malloc(pattern_cap);
    size_t byte_len = 0;

    const char *p = hex_pattern;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;

        int hi = hex_val(*p++);
        if (hi < 0) continue; // Skip invalid chars

        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;

        int lo = hex_val(*p++);
        if (lo < 0) break;

        if (byte_len >= pattern_cap) {
            pattern_cap *= 2;
            bytes = (uint8_t *)realloc(bytes, pattern_cap);
        }
        bytes[byte_len++] = (uint8_t)((hi << 4) | lo);
    }

    if (byte_len == 0) {
        free(bytes);
        return false;
    }

    // Search for byte sequence in buffer
    bool found = false;
    if (buf_len >= byte_len) {
        for (size_t i = 0; i <= buf_len - byte_len; i++) {
            if (memcmp(buffer + i, bytes, byte_len) == 0) {
                found = true;
                break;
            }
        }
    }

    free(bytes);
    return found;
}

/* --- Binary Regex Engine --- */

typedef enum {
    TOKEN_CHAR,
    TOKEN_WILDCARD,
    TOKEN_SET,
    TOKEN_NEG_SET
} TokenType;

typedef enum {
    QUANT_EXACT_ONE,
    QUANT_ZERO_OR_MORE,
    QUANT_ONE_OR_MORE,
    QUANT_ZERO_OR_ONE
} QuantifierType;

typedef struct {
    TokenType type;
    uint8_t ch;
    bool char_mask[256];
    QuantifierType quant;
} RegexToken;

static bool token_matches_byte(const RegexToken *tok, uint8_t b) {
    switch (tok->type) {
        case TOKEN_CHAR:
            return b == tok->ch;
        case TOKEN_WILDCARD:
            return true; // Match any byte including \0
        case TOKEN_SET:
            return tok->char_mask[b];
        case TOKEN_NEG_SET:
            return !tok->char_mask[b];
    }
    return false;
}

static size_t parse_regex_tokens(const char *pattern, RegexToken **out_tokens) {
    size_t cap = 64;
    RegexToken *tokens = (RegexToken *)malloc(sizeof(RegexToken) * cap);
    size_t count = 0;

    const char *p = pattern;
    while (*p) {
        if (count >= cap) {
            cap *= 2;
            tokens = (RegexToken *)realloc(tokens, sizeof(RegexToken) * cap);
        }

        RegexToken tok;
        memset(&tok, 0, sizeof(RegexToken));
        tok.quant = QUANT_EXACT_ONE;

        if (*p == '\\') {
            p++;
            if (!*p) break;
            if (*p == 'x' || *p == 'X') {
                // Hex escape sequence \xHH
                p++;
                int hi = hex_val(*p ? *p++ : '0');
                int lo = hex_val(*p ? *p++ : '0');
                if (hi >= 0 && lo >= 0) {
                    tok.type = TOKEN_CHAR;
                    tok.ch = (uint8_t)((hi << 4) | lo);
                } else {
                    tok.type = TOKEN_CHAR;
                    tok.ch = 'x';
                }
            } else if (*p == 'n') {
                tok.type = TOKEN_CHAR; tok.ch = '\n'; p++;
            } else if (*p == 'r') {
                tok.type = TOKEN_CHAR; tok.ch = '\r'; p++;
            } else if (*p == 't') {
                tok.type = TOKEN_CHAR; tok.ch = '\t'; p++;
            } else if (*p == '0') {
                tok.type = TOKEN_CHAR; tok.ch = '\0'; p++;
            } else {
                tok.type = TOKEN_CHAR; tok.ch = (uint8_t)*p; p++;
            }
        } else if (*p == '.') {
            tok.type = TOKEN_WILDCARD;
            p++;
        } else if (*p == '[') {
            p++;
            if (*p == '^') {
                tok.type = TOKEN_NEG_SET;
                p++;
            } else {
                tok.type = TOKEN_SET;
            }
            while (*p && *p != ']') {
                if (*(p + 1) == '-' && *(p + 2) && *(p + 2) != ']') {
                    uint8_t start = (uint8_t)*p;
                    uint8_t end = (uint8_t)*(p + 2);
                    for (int c = start; c <= end; c++) {
                        tok.char_mask[c] = true;
                    }
                    p += 3;
                } else {
                    tok.char_mask[(uint8_t)*p] = true;
                    p++;
                }
            }
            if (*p == ']') p++;
        } else {
            tok.type = TOKEN_CHAR;
            tok.ch = (uint8_t)*p;
            p++;
        }

        // Check for quantifier attached to this token
        if (*p == '*') {
            tok.quant = QUANT_ZERO_OR_MORE;
            p++;
        } else if (*p == '+') {
            tok.quant = QUANT_ONE_OR_MORE;
            p++;
        } else if (*p == '?') {
            tok.quant = QUANT_ZERO_OR_ONE;
            p++;
        }

        tokens[count++] = tok;
    }

    *out_tokens = tokens;
    return count;
}

static bool match_tokens_recursive(const RegexToken *tokens, size_t num_tokens, size_t tok_idx,
                                   const uint8_t *buffer, size_t buf_len, size_t buf_idx) {
    if (tok_idx == num_tokens) {
        return true; // Match completed successfully!
    }

    const RegexToken *tok = &tokens[tok_idx];

    switch (tok->quant) {
        case QUANT_EXACT_ONE:
            if (buf_idx < buf_len && token_matches_byte(tok, buffer[buf_idx])) {
                return match_tokens_recursive(tokens, num_tokens, tok_idx + 1, buffer, buf_len, buf_idx + 1);
            }
            return false;

        case QUANT_ZERO_OR_ONE:
            // Try matching 0 first
            if (match_tokens_recursive(tokens, num_tokens, tok_idx + 1, buffer, buf_len, buf_idx)) {
                return true;
            }
            // Try matching 1
            if (buf_idx < buf_len && token_matches_byte(tok, buffer[buf_idx])) {
                return match_tokens_recursive(tokens, num_tokens, tok_idx + 1, buffer, buf_len, buf_idx + 1);
            }
            return false;

        case QUANT_ZERO_OR_MORE: {
            // Greedy: find max matches then backtrack
            size_t max_m = 0;
            while (buf_idx + max_m < buf_len && token_matches_byte(tok, buffer[buf_idx + max_m])) {
                max_m++;
            }
            for (size_t m = max_m; ; m--) {
                if (match_tokens_recursive(tokens, num_tokens, tok_idx + 1, buffer, buf_len, buf_idx + m)) {
                    return true;
                }
                if (m == 0) break;
            }
            return false;
        }

        case QUANT_ONE_OR_MORE: {
            size_t max_m = 0;
            while (buf_idx + max_m < buf_len && token_matches_byte(tok, buffer[buf_idx + max_m])) {
                max_m++;
            }
            if (max_m == 0) return false;
            for (size_t m = max_m; m >= 1; m--) {
                if (match_tokens_recursive(tokens, num_tokens, tok_idx + 1, buffer, buf_len, buf_idx + m)) {
                    return true;
                }
            }
            return false;
        }
    }

    return false;
}

bool match_regex(const uint8_t *buffer, size_t buf_len, const char *regex_pattern) {
    if (!buffer || !regex_pattern) return false;

    RegexToken *tokens = NULL;
    size_t num_tokens = parse_regex_tokens(regex_pattern, &tokens);
    if (num_tokens == 0) {
        free(tokens);
        return false;
    }

    bool matched = false;
    for (size_t start = 0; start <= buf_len; start++) {
        if (match_tokens_recursive(tokens, num_tokens, 0, buffer, buf_len, start)) {
            matched = true;
            break;
        }
    }

    free(tokens);
    return matched;
}
