#include "evaluator.h"
#include "matcher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#if defined(_WIN32) || defined(_WIN64)
  #define strnicmp_custom _strnicmp
  #define strdup_custom _strdup
#else
  #define strnicmp_custom strncasecmp
  #define strdup_custom strdup
#endif


typedef enum {
    TOK_TERM_HEX,
    TOK_TERM_REGEX,
    TOK_AND,
    TOK_OR,
    TOK_NOT,
    TOK_LPAREN,
    TOK_RPAREN
} EvalTokenType;

typedef struct {
    EvalTokenType type;
    char *value; // Quoted pattern for HEX/REGEX terms
} EvalToken;

static void free_tokens(EvalToken *tokens, size_t count) {
    if (!tokens) return;
    for (size_t i = 0; i < count; i++) {
        if (tokens[i].value) {
            free(tokens[i].value);
        }
    }
    free(tokens);
}

static char *extract_quoted_string(const char **pp) {
    const char *p = *pp;
    if (*p != '"') return NULL;
    p++; // Skip opening quote

    size_t cap = 64;
    char *str = (char *)malloc(cap);
    size_t len = 0;

    while (*p) {
        if (*p == '\\' && *(p + 1) == '"') {
            if (len + 1 >= cap) { cap *= 2; str = (char *)realloc(str, cap); }
            str[len++] = '"';
            p += 2;
        } else if (*p == '"') {
            p++; // Skip closing quote
            break;
        } else {
            if (len + 1 >= cap) { cap *= 2; str = (char *)realloc(str, cap); }
            str[len++] = *p++;
        }
    }
    str[len] = '\0';
    *pp = p;
    return str;
}

static size_t tokenize_rule(const char *rule_expr, EvalToken **out_tokens) {
    size_t cap = 32;
    EvalToken *tokens = (EvalToken *)malloc(sizeof(EvalToken) * cap);
    size_t count = 0;

    const char *p = rule_expr;

    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;

        if (count >= cap) {
            cap *= 2;
            tokens = (EvalToken *)realloc(tokens, sizeof(EvalToken) * cap);
        }

        if (*p == '(') {
            tokens[count++] = (EvalToken){ TOK_LPAREN, NULL };
            p++;
        } else if (*p == ')') {
            tokens[count++] = (EvalToken){ TOK_RPAREN, NULL };
            p++;
        } else if (strnicmp_custom(p, "HEX:", 4) == 0) {
            p += 4;
            while (*p && isspace((unsigned char)*p)) p++;
            char *val = extract_quoted_string(&p);
            tokens[count++] = (EvalToken){ TOK_TERM_HEX, val ? val : strdup_custom("") };
        } else if (strnicmp_custom(p, "REGEX:", 6) == 0) {
            p += 6;
            while (*p && isspace((unsigned char)*p)) p++;
            char *val = extract_quoted_string(&p);
            tokens[count++] = (EvalToken){ TOK_TERM_REGEX, val ? val : strdup_custom("") };
        } else if (strnicmp_custom(p, "AND", 3) == 0 && (isspace((unsigned char)p[3]) || p[3] == '(' || p[3] == '\0')) {
            tokens[count++] = (EvalToken){ TOK_AND, NULL };
            p += 3;
        } else if (strnicmp_custom(p, "OR", 2) == 0 && (isspace((unsigned char)p[2]) || p[2] == '(' || p[2] == '\0')) {
            tokens[count++] = (EvalToken){ TOK_OR, NULL };
            p += 2;
        } else if (strnicmp_custom(p, "NOT", 3) == 0 && (isspace((unsigned char)p[3]) || p[3] == '(' || p[3] == '\0')) {
            tokens[count++] = (EvalToken){ TOK_NOT, NULL };
            p += 3;
        } else if (*p == '"') {
            // Default to REGEX if quoted string directly given
            char *val = extract_quoted_string(&p);
            tokens[count++] = (EvalToken){ TOK_TERM_REGEX, val ? val : strdup_custom("") };
        } else {
            // Skip unrecognized character
            p++;
        }
    }

    *out_tokens = tokens;
    return count;
}

static int get_precedence(EvalTokenType type) {
    switch (type) {
        case TOK_NOT: return 3;
        case TOK_AND: return 2;
        case TOK_OR:  return 1;
        default: return 0;
    }
}

bool evaluate_rule_expression(const char *rule_expr, const uint8_t *buffer, size_t buf_len) {
    if (!rule_expr || !*rule_expr) return false;

    EvalToken *tokens = NULL;
    size_t count = tokenize_rule(rule_expr, &tokens);
    if (count == 0) {
        free_tokens(tokens, count);
        return false;
    }

    // Shunting-Yard Algorithm to convert Tokens to RPN & Evaluate directly
    EvalToken *output_queue = (EvalToken *)malloc(sizeof(EvalToken) * count);
    size_t out_count = 0;

    EvalTokenType op_stack[64];
    size_t op_top = 0;

    for (size_t i = 0; i < count; i++) {
        EvalToken tok = tokens[i];
        if (tok.type == TOK_TERM_HEX || tok.type == TOK_TERM_REGEX) {
            output_queue[out_count++] = tok;
        } else if (tok.type == TOK_NOT || tok.type == TOK_AND || tok.type == TOK_OR) {
            while (op_top > 0 && op_stack[op_top - 1] != TOK_LPAREN &&
                   get_precedence(op_stack[op_top - 1]) >= get_precedence(tok.type)) {
                output_queue[out_count++] = (EvalToken){ op_stack[--op_top], NULL };
            }
            op_stack[op_top++] = tok.type;
        } else if (tok.type == TOK_LPAREN) {
            op_stack[op_top++] = TOK_LPAREN;
        } else if (tok.type == TOK_RPAREN) {
            while (op_top > 0 && op_stack[op_top - 1] != TOK_LPAREN) {
                output_queue[out_count++] = (EvalToken){ op_stack[--op_top], NULL };
            }
            if (op_top > 0 && op_stack[op_top - 1] == TOK_LPAREN) {
                op_top--; // Pop '('
            }
        }
    }

    while (op_top > 0) {
        output_queue[out_count++] = (EvalToken){ op_stack[--op_top], NULL };
    }

    // Evaluate RPN Queue
    bool val_stack[64];
    size_t val_top = 0;

    for (size_t i = 0; i < out_count; i++) {
        EvalToken tok = output_queue[i];

        if (tok.type == TOK_TERM_HEX) {
            bool res = match_hex(buffer, buf_len, tok.value);
            val_stack[val_top++] = res;
        } else if (tok.type == TOK_TERM_REGEX) {
            bool res = match_regex(buffer, buf_len, tok.value);
            val_stack[val_top++] = res;
        } else if (tok.type == TOK_NOT) {
            if (val_top > 0) {
                val_stack[val_top - 1] = !val_stack[val_top - 1];
            }
        } else if (tok.type == TOK_AND) {
            if (val_top >= 2) {
                bool b = val_stack[--val_top];
                bool a = val_stack[--val_top];
                val_stack[val_top++] = a && b;
            }
        } else if (tok.type == TOK_OR) {
            if (val_top >= 2) {
                bool b = val_stack[--val_top];
                bool a = val_stack[--val_top];
                val_stack[val_top++] = a || b;
            }
        }
    }

    bool final_result = (val_top > 0) ? val_stack[val_top - 1] : false;

    free(output_queue);
    free_tokens(tokens, count);

    return final_result;
}
