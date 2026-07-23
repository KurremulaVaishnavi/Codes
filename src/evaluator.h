#ifndef EVALUATOR_H
#define EVALUATOR_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/**
 * Evaluates a rule string containing boolean operators (AND, OR, NOT, parentheses)
 * and search terms (HEX: "..." or REGEX: "...") against a binary file buffer.
 *
 * @param rule_expr Single rule line string
 * @param buffer Raw file bytes
 * @param buf_len Length of raw file bytes
 * @return true if the rule expression evaluates to true, false otherwise
 */
bool evaluate_rule_expression(const char *rule_expr, const uint8_t *buffer, size_t buf_len);

#endif // EVALUATOR_H
