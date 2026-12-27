/* A small JSON reader: enough for the services this app talks to. */
#ifndef ISTJM_JSON_H
#define ISTJM_JSON_H

typedef enum { J_NULL, J_BOOL, J_NUMBER, J_STRING, J_ARRAY, J_OBJECT } JsonType;

typedef struct Json {
    JsonType type;
    char *key;            /* set for members of an object */
    char *text;           /* J_STRING, UTF-8 */
    double number;        /* J_NUMBER, or 0/1 for J_BOOL */
    struct Json *child;   /* first item of an array or object */
    struct Json *next;
} Json;

Json *json_parse(const char *text);   /* NULL if the text is not valid JSON */
void json_free(Json *node);
const Json *json_get(const Json *object, const char *key);         /* safe on NULL */
const char *json_text(const Json *object, const char *key);        /* "" if absent */
double json_number(const Json *object, const char *key, double otherwise);

#endif
