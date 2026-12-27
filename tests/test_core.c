/* Tests for the decision rules, the JSON reader and input reading. Needs no internet. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/engine.h"
#include "../src/json.h"

static int failures, checks;
#define CHECK(x) do { checks++; if (!(x)) { failures++; printf("FAILED line %d: %s\n", __LINE__, #x); } } while (0)

static Answer ask(Facts f) { Answer a; judge(&f, &a); return a; }
/* A site that cannot be opened: correct address, no connection. */
static Facts broken(void) {
    return (Facts){ .online = 1, .my_dns = DNS_SAME, .true_dns = DNS_FOUND, .normal.reach = REACH_TIMEOUT,
                    .direct.reach = REACH_TIMEOUT, .tcp = REACH_TIMEOUT, .plain.reach = REACH_TIMEOUT, .isp = "TestNet", .country = "Kenya" };
}

static void test_judge(void) {
    Facts f = { .online = 1, .normal = { .reach = REACH_OK, .status = 200 } };
    CHECK(ask(f).verdict == V_OPEN);
    f.normal.geo_notice = 1;                                 CHECK(ask(f).verdict == V_REGION && !ask(f).likely);
    f.normal = (Page){ .reach = REACH_OK, .status = 403, .challenge = 1 };
    f.outside.abroad_up = f.outside.abroad_clean = 3;        CHECK(ask(f).verdict == V_OPEN);
    f.normal.challenge = 0;                                  CHECK(ask(f).verdict == V_REGION && ask(f).likely);
    f.outside.home_up = f.outside.home_clean = 1;            CHECK(ask(f).verdict == V_OPEN);
    f.outside = (Outside){ .abroad_up = 3 };                 CHECK(ask(f).verdict == V_OPEN);
    f.normal.status = 503;                                   CHECK(ask(f).verdict == V_DOWN && !ask(f).likely);
    f.outside.abroad_clean = 3;                              CHECK(ask(f).verdict == V_UNCLEAR);
    f.outside = (Outside){ 0 };                              CHECK(ask(f).verdict == V_DOWN && ask(f).likely);

    f = broken(); f.online = 0;                              CHECK(ask(f).verdict == V_OFFLINE);
    f = broken();                                            CHECK(ask(f).verdict == V_UNCLEAR);
    f.outside.abroad_down = 3;                               CHECK(ask(f).verdict == V_DOWN && !ask(f).likely);
    f.outside = (Outside){ .abroad_up = 3 };                 CHECK(ask(f).verdict == V_BLOCKED);
    f.name_cut = 1;                                          CHECK(ask(f).verdict == V_ISP);
    f.name_cut = 0; f.outside.home_up = 1;                   CHECK(ask(f).verdict == V_ISP && strstr(ask(f).why, "TestNet"));
    f.outside.home_up = 0; f.outside.home_down = 2;          CHECK(ask(f).verdict == V_REGION && strstr(ask(f).why, "Kenya"));

    /* A poor route is not a block, even when everyone else can open the site. */
    f = broken(); f.outside = (Outside){ .abroad_up = 3, .home_up = 2 };
    f.tries_bad = 7;                                         CHECK(ask(f).verdict == V_ISP);
    f.tries_bad = 3; f.tries_ok = 4;                         CHECK(ask(f).verdict == V_SHAKY && strstr(ask(f).why, "4 of 7"));
    f.outside = (Outside){ 0 };                              CHECK(ask(f).verdict == V_SHAKY);
    f.outside.abroad_down = 3;                               CHECK(ask(f).verdict == V_DOWN);
    f = broken(); f.outside.abroad_up = 3; f.tries_ok = 7; f.name_cut = 1; CHECK(ask(f).verdict == V_ISP);
    f = (Facts){ .online = 1, .second_try = 1, .normal = { .reach = REACH_OK, .status = 200 } }; CHECK(ask(f).verdict == V_SHAKY);

    f = broken(); f.true_dns = DNS_MISSING; f.my_dns = DNS_NONE; CHECK(ask(f).verdict == V_NOSITE);
    f = broken(); f.direct = (Page){ .reach = REACH_OK, .status = 200 };
    CHECK(ask(f).verdict == V_UNCLEAR);
    f.my_dns = DNS_NONE;                                     CHECK(ask(f).verdict == V_ISP && !ask(f).likely);
    f.my_dns = DNS_FAKE;                                     CHECK(ask(f).verdict == V_ISP && !ask(f).likely);
    f.my_dns = DNS_DIFFERENT;                                CHECK(ask(f).verdict == V_UNCLEAR);
    f.normal.reach = REACH_BAD_CERT;                         CHECK(ask(f).verdict == V_ISP && ask(f).likely);

    f = broken(); f.plain = (Page){ .reach = REACH_OK, .status = 200, .isp_notice = 1 }; CHECK(ask(f).verdict == V_ISP);
    f.plain.isp_notice = 0; f.direct.reach = REACH_REFUSED;      CHECK(ask(f).verdict == V_OPEN);
    f.plain.to_https = 1; f.outside.abroad_up = 3;           CHECK(ask(f).verdict == V_BLOCKED);
    f = broken(); f.direct.reach = REACH_BAD_CERT;               CHECK(ask(f).verdict == V_UNCLEAR);
    f.outside.abroad_cert_ok = 2;                            CHECK(ask(f).verdict == V_ISP);

    f = (Facts){ .is_ip = 1, .online = 1, .tcp = REACH_OK };     CHECK(ask(f).verdict == V_OPEN);
    f.tcp = REACH_TIMEOUT; f.outside.abroad_down = 3;            CHECK(ask(f).verdict == V_DOWN);
    f.ping = 1;                                              CHECK(ask(f).verdict == V_OPEN);
    f.outside = (Outside){ .abroad_up = 3 };                 CHECK(ask(f).verdict == V_BLOCKED);
}

static Page page(int status, const char *body, const char *url) {
    Page p = { .reach = REACH_OK, .status = status };
    read_page(&p, body, url);
    return p;
}

static void test_pages(void) {
    CHECK(page(451, "", "").geo_notice);
    CHECK(page(403, "sorry, this service is not available in your country.", "").geo_notice);
    CHECK(!page(403, "forbidden", "").geo_notice);
    CHECK(!page(200, "<title>news</title> some items are not available in your country", "").geo_notice);
    CHECK(page(200, "<title>not available in your region</title>", "").geo_notice);
    CHECK(page(200, "", "https://x.com/unavailable-in-your-region").geo_notice);
    CHECK(page(200, "this website has been blocked", "").isp_notice);
    CHECK(!page(200, "wooden building blocks shop", "").isp_notice);
}

static void test_targets(void) {
    Target t;
    CHECK(!parse_target(L" https://User:pw@Example.COM:8443/a?b#c ", &t) && !strcmp(t.host, "example.com") && t.port == 8443);
    CHECK(!parse_target(L"example.com.", &t) && !strcmp(t.host, "example.com") && !t.port && !t.is_ip);
    CHECK(!parse_target(L"example.com?next=http://b.com", &t) && !strcmp(t.host, "example.com"));
    CHECK(!parse_target(L"b\x00fc" L"cher.de", &t) && !strcmp(t.host, "xn--bcher-kva.de"));
    CHECK(!parse_target(L"8.8.8.8:53", &t) && t.is_ip && t.port == 53);
    static const wchar_t *const BAD[] = { L"", L"   ", L"localhost", L"a..b", L".com", L"hello world", L"1.2.3", L"256.1.1.1", L"999",
        L"192.168.1.1", L"127.0.0.1", L"::1", L"[::1]:80", L"a.com:0", L"a.com:70000", L"a.com:x", L"a.com:", L"a\"b.com", L"@", L"://", NULL };
    for (int i = 0; BAD[i]; i++) { checks++; if (!parse_target(BAD[i], &t)) { failures++; printf("accepted: %ls\n", BAD[i]); } }
    wchar_t huge[2000];
    wmemset(huge, L'a', 1999); huge[1999] = 0;
    CHECK(parse_target(huge, &t));
}

static void test_json(void) {
    Json *j = json_parse("{\"a\":{\"n\":-1.5e1},\"s\":\"x\\u00e9\\ud83d\\ude00\\n\",\"l\":[1,true,null],\"e\":{}}");
    CHECK(j && json_number(json_get(j, "a"), "n", 0) == -15);
    CHECK(j && !strcmp(json_text(j, "s"), "x\xC3\xA9\xF0\x9F\x98\x80\n"));
    CHECK(!strcmp(json_text(NULL, "x"), "") && !strcmp(json_text(j, "a"), ""));
    json_free(j);
    static const char *const BAD[] = { "", "{", "[1,", "\"abc", "\"\\", "\"\\u12", "{\"a\"}", "{\"a\":}", "[1 2]", "{} x", "nul", NULL };
    for (int i = 0; BAD[i]; i++) CHECK(!(j = json_parse(BAD[i])));
    char deep[500];
    memset(deep, '[', 499); deep[499] = 0;
    CHECK(!json_parse(deep));
    /* Damaged copies of a real-looking reply must never crash the reader (run under AddressSanitizer). */
    static const char SAMPLE[] = "{\"results\":[{\"probe\":{\"country\":\"KE\",\"asn\":123},\"result\":{\"status\":\"f\\u0041\",\"statusCode\":null}}]}";
    srand(1);
    for (int i = 0; i < 200000; i++) {
        char text[sizeof SAMPLE];
        memcpy(text, SAMPLE, sizeof text);
        for (int k = rand() % 4; k >= 0; k--) text[(size_t)rand() % (sizeof text - 1)] = "\"\\{}[],:u0"[rand() % 11];
        json_free(json_parse(text));
    }
}

int main(void) {
    engine_start();
    test_judge(); test_pages(); test_targets(); test_json();
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
