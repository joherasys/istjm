#include "json.h"
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 32

static const char *skip(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

void json_free(Json *node) {
    while (node) {
        Json *next = node->next;
        json_free(node->child);
        free(node->key);
        free(node->text);
        free(node);
        node = next;
    }
}

static int hex4(const char *p, unsigned *out) {
    unsigned value = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        value <<= 4;
        if (c >= '0' && c <= '9') value |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') value |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') value |= (unsigned)(c - 'A' + 10);
        else return 0;   /* also stops at the end of the text */
    }
    *out = value;
    return 1;
}

static char *put_utf8(char *o, unsigned c) {
    if (c < 0x80) *o++ = (char)c;
    else if (c < 0x800) { *o++ = (char)(0xC0 | c >> 6); *o++ = (char)(0x80 | (c & 63)); }
    else if (c < 0x10000) {
        *o++ = (char)(0xE0 | c >> 12); *o++ = (char)(0x80 | (c >> 6 & 63)); *o++ = (char)(0x80 | (c & 63));
    } else {
        *o++ = (char)(0xF0 | c >> 18); *o++ = (char)(0x80 | (c >> 12 & 63));
        *o++ = (char)(0x80 | (c >> 6 & 63)); *o++ = (char)(0x80 | (c & 63));
    }
    return o;
}

/* p is just after the opening quote. The decoded text is never longer than the source. */
static const char *read_string(const char *p, char **out) {
    const char *end = p;
    while (*end && *end != '"') {
        if (*end == '\\' && !*++end) return NULL;
        end++;
    }
    if (!*end) return NULL;
    char *buffer = malloc((size_t)(end - p) + 1), *o = buffer;
    if (!buffer) return NULL;
    while (p < end) {
        if (*p != '\\') { *o++ = *p++; continue; }
        p++;
        char c = *p++;
        unsigned code, low;
        switch (c) {
        case 'n': *o++ = '\n'; break;
        case 't': *o++ = '\t'; break;
        case 'r': *o++ = '\r'; break;
        case 'b': case 'f': *o++ = ' '; break;
        case '"': case '\\': case '/': *o++ = c; break;
        case 'u':
            if (!hex4(p, &code)) { free(buffer); return NULL; }
            p += 4;
            if (code >= 0xD800 && code < 0xDC00 && p[0] == '\\' && p[1] == 'u' &&
                hex4(p + 2, &low) && low >= 0xDC00 && low < 0xE000) {
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                p += 6;
            } else if (code >= 0xD800 && code < 0xE000) code = '?';
            o = put_utf8(o, code ? code : '?');
            break;
        default: free(buffer); return NULL;
        }
    }
    *o = 0;
    *out = buffer;
    return end + 1;
}

static const char *read_value(const char *p, Json *node, int depth);

static const char *read_items(const char *p, Json *parent, char close, int depth) {
    Json **tail = &parent->child;
    p = skip(p);
    if (*p == close) return p + 1;
    for (;;) {
        Json *item = calloc(1, sizeof *item);
        if (!item) return NULL;
        *tail = item;
        tail = &item->next;
        if (close == '}') {
            p = skip(p);
            if (*p != '"' || !(p = read_string(p + 1, &item->key))) return NULL;
            p = skip(p);
            if (*p++ != ':') return NULL;
        }
        if (!(p = read_value(p, item, depth + 1))) return NULL;
        p = skip(p);
        if (*p == close) return p + 1;
        if (*p++ != ',') return NULL;
    }
}

static const char *read_value(const char *p, Json *node, int depth) {
    char *end;
    if (depth > MAX_DEPTH) return NULL;
    p = skip(p);
    switch (*p) {
    case '{': node->type = J_OBJECT; return read_items(p + 1, node, '}', depth);
    case '[': node->type = J_ARRAY; return read_items(p + 1, node, ']', depth);
    case '"': node->type = J_STRING; return read_string(p + 1, &node->text);
    }
    if (!strncmp(p, "null", 4)) return p + 4;
    if (!strncmp(p, "true", 4)) { node->type = J_BOOL; node->number = 1; return p + 4; }
    if (!strncmp(p, "false", 5)) { node->type = J_BOOL; return p + 5; }
    if (*p != '-' && (*p < '0' || *p > '9')) return NULL;
    node->type = J_NUMBER;
    node->number = strtod(p, &end);
    return end == p ? NULL : end;
}

Json *json_parse(const char *text) {
    Json *root = calloc(1, sizeof *root);
    if (!root) return NULL;
    const char *end = read_value(text, root, 0);
    if (!end || *skip(end)) { json_free(root); return NULL; }
    return root;
}

const Json *json_get(const Json *object, const char *key) {
    if (!object || object->type != J_OBJECT) return NULL;
    for (const Json *n = object->child; n; n = n->next)
        if (!strcmp(n->key, key)) return n;
    return NULL;
}

const char *json_text(const Json *object, const char *key) {
    const Json *n = json_get(object, key);
    return n && n->type == J_STRING ? n->text : "";
}

double json_number(const Json *object, const char *key, double otherwise) {
    const Json *n = json_get(object, key);
    return n && (n->type == J_NUMBER || n->type == J_BOOL) ? n->number : otherwise;
}
