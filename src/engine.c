#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine.h"
#include "json.h"

#ifndef WINHTTP_OPTION_RESOLUTION_HOSTNAME
#define WINHTTP_OPTION_RESOLUTION_HOSTNAME 203   /* connect to this address, keep the site's name */
#endif

#define CONNECT_MS 5000
#define REPLY_MS 10000
#define MAX_BODY (512 * 1024)
#define MAX_IPS 3
#define TRIES 7
#define TRY_MS 3000
#define AGENT L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) ISTJM/1.0"

enum { S_INTERNET = 1, S_MY_DNS, S_TRUE_DNS, S_OPEN, S_CONNECT, S_DIRECT, S_NAME, S_PLAIN, S_TRIES, S_PING, S_OUTSIDE, S_TESTER = 20 };

static HINTERNET web_direct, web_proxy;   /* without and with the computer's proxy setting */
static SRWLOCK network_lock = SRWLOCK_INIT;
static struct { ULONGLONG when; char isp[96], cc[3], country[64]; int asn; } network;

int engine_start(void) {
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return 0;
    web_direct = WinHttpOpen(AGENT, WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    web_proxy = WinHttpOpen(AGENT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, NULL, NULL, 0);
    return web_direct && web_proxy;
}

/* ---------- reading what the user typed ---------- */

const char *parse_target(const wchar_t *text, Target *t) {
    static const char *const BAD = "That does not look like a site or IP address. Try something like example.com";
    wchar_t host[256];
    size_t n = 0;
    memset(t, 0, sizeof *t);

    while (*text == L' ' || *text == L'\t') text++;
    const wchar_t *scheme = wcsstr(text, L"://");
    if (scheme && scheme == text + wcscspn(text, L":/?#")) text = scheme + 3;   /* not one inside a longer link */
    size_t length = wcscspn(text, L"/?# \t\r\n");
    for (size_t i = 0; i < length; i++)
        if (text[i] == L'@') { text += i + 1; length -= i + 1; i = (size_t)-1; }   /* drop user:password@ */
    if (text[0] == L'[') return "IPv6 addresses are not supported yet. Enter the site's name instead.";
    for (; n < length && text[n] != L':'; n++) {
        if (n >= 253) return BAD;
        host[n] = text[n];
    }
    if (n < length) {
        long port = 0;
        size_t i = n + 1;
        for (; i < length && text[i] >= L'0' && text[i] <= L'9' && port < 100000; i++) port = port * 10 + (text[i] - L'0');
        if (i < length && wcschr(text + n + 1, L':')) return "IPv6 addresses are not supported yet. Enter the site's name instead.";
        if (i < length || port < 1 || port > 65535) return "The port, the number after the colon, must be from 1 to 65535.";
        t->port = (int)port;
    }
    while (n && host[n - 1] == L'.') n--;
    host[n] = 0;
    if (!n) return "Type a site or IP address first.";

    wchar_t ascii[256];
    if (!IdnToAscii(0, host, -1, ascii, 256)) return BAD;
    int dots = 0, letters = 0;
    for (n = 0; ascii[n]; n++) {
        wchar_t c = ascii[n];
        if (c >= L'A' && c <= L'Z') c += 32;
        if (c == L'.') { if (!n || ascii[n - 1] == L'.') return BAD; dots++; }
        else if ((c >= L'a' && c <= L'z') || c == L'-' || c == L'_') letters = 1;
        else if (c < L'0' || c > L'9') return BAD;
        t->host[n] = (char)c;
    }
    if (!letters) {
        struct in_addr ip;
        if (dots != 3 || inet_pton(AF_INET, t->host, &ip) != 1) return "An IP address has four numbers from 0 to 255, like 1.2.3.4";
        if (!is_public_ipv4(ntohl(ip.s_addr))) return "That address is private or reserved, so it is not a server on the public internet.";
        t->is_ip = 1;
    } else if (!dots) return BAD;
    return NULL;
}

void target_text(const Target *t, char *out, size_t size) {
    if (t->port) snprintf(out, size, "%s:%d", t->host, t->port);
    else snprintf(out, size, "%s", t->host);
}

/* ---------- web requests ---------- */

typedef struct {
    const char *host, *path;
    int port, https;
    const char *pin;           /* connect to this address instead of looking the name up */
    const char *post;          /* JSON to send, or NULL for GET */
    const wchar_t *headers;
    int follow, any_cert, proxy, timeout;
} Request;

typedef struct {
    Reach reach;
    int status, challenge;
    char *body;                /* always ends with 0; NULL unless reach is REACH_OK */
    wchar_t url[2048], location[2048];
    wchar_t cert_name[256];    /* only filled in for any_cert requests */
} Reply;

static void CALLBACK on_secure_failure(HINTERNET h, DWORD_PTR context, DWORD status, void *info, DWORD size) {
    (void)h; (void)size;
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE && context && info) *(DWORD *)context = *(DWORD *)info;
}

static Reach reach_from_error(DWORD error, DWORD secure) {
    switch (error) {
    case ERROR_WINHTTP_TIMEOUT: return REACH_TIMEOUT;
    case ERROR_WINHTTP_CANNOT_CONNECT: return REACH_REFUSED;
    case ERROR_WINHTTP_CONNECTION_ERROR: case ERROR_WINHTTP_INVALID_SERVER_RESPONSE: return REACH_CUT;
    case ERROR_WINHTTP_NAME_NOT_RESOLVED: return REACH_NO_DNS;
    case ERROR_WINHTTP_SECURE_FAILURE:
        return secure & ~(DWORD)WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR ? REACH_BAD_CERT : REACH_TLS;
    default: return REACH_OTHER;
    }
}

static char *read_body(HINTERNET request) {
    size_t used = 0, room = 16384;
    char *body = malloc(room + 1);
    ULONGLONG stop = GetTickCount64() + REPLY_MS;
    while (body && used < MAX_BODY && GetTickCount64() < stop) {
        DWORD got = 0;
        if (used == room) {
            char *bigger = realloc(body, room * 2 + 1);
            if (!bigger) break;
            body = bigger;
            room *= 2;
        }
        if (!WinHttpReadData(request, body + used, (DWORD)(room - used), &got) || !got) break;
        used += got;
    }
    if (body) {
        for (size_t i = 0; i < used; i++) if (!body[i]) body[i] = ' ';
        body[used] = 0;
    }
    return body;
}

static void fetch(const Request *q, Reply *r) {
    wchar_t host[256], path[1024], pin[64];
    HINTERNET connection = NULL, request = NULL;
    DWORD secure = 0, size, value;
    DWORD_PTR context = (DWORD_PTR)&secure;
    memset(r, 0, sizeof *r);
    r->reach = REACH_OTHER;

    MultiByteToWideChar(CP_UTF8, 0, q->host, -1, host, 256);
    if (!MultiByteToWideChar(CP_UTF8, 0, q->path, -1, path, 1024)) return;
    connection = WinHttpConnect(q->proxy ? web_proxy : web_direct, host, (INTERNET_PORT)q->port, 0);
    if (!connection) return;
    request = WinHttpOpenRequest(connection, q->post ? L"POST" : L"GET", path, NULL, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, (q->https ? WINHTTP_FLAG_SECURE : 0) | WINHTTP_FLAG_REFRESH);
    if (!request) goto done;

    int connect_ms = q->timeout ? q->timeout : CONNECT_MS;
    WinHttpSetTimeouts(request, 8000, connect_ms, REPLY_MS, REPLY_MS);
    value = 1;
    WinHttpSetOption(request, WINHTTP_OPTION_CONNECT_RETRIES, &value, sizeof value);
    value = WINHTTP_DISABLE_COOKIES | (q->follow ? 0 : WINHTTP_DISABLE_REDIRECTS);
    WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &value, sizeof value);
    value = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(request, WINHTTP_OPTION_DECOMPRESSION, &value, sizeof value);
    if (q->pin) {
        MultiByteToWideChar(CP_UTF8, 0, q->pin, -1, pin, 64);
        /* Without this the test would quietly go to the wrong address, so give up instead. */
        if (!WinHttpSetOption(request, WINHTTP_OPTION_RESOLUTION_HOSTNAME, pin, (DWORD)wcslen(pin))) goto done;
    }
    if (q->any_cert) {
        value = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &value, sizeof value);
    }
    WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof context);
    WinHttpSetStatusCallback(request, on_secure_failure, WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0);

    size = q->post ? (DWORD)strlen(q->post) : 0;
    if (!WinHttpSendRequest(request, q->headers, q->headers ? (DWORD)-1 : 0, (void *)q->post, size, size, 0) ||
        !WinHttpReceiveResponse(request, NULL)) {
        r->reach = reach_from_error(GetLastError(), secure);
        goto done;
    }
    size = sizeof value;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &value, &size, NULL);
    r->status = (int)value;
    size = sizeof r->url;
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_URL, r->url, &size)) r->url[0] = 0;
    size = sizeof r->location;
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_LOCATION, NULL, r->location, &size, NULL)) r->location[0] = 0;
    PCCERT_CONTEXT cert = NULL;
    size = sizeof cert;
    if (q->https && q->any_cert && WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &size) && cert) {
        CertGetNameStringW(cert, CERT_NAME_DNS_TYPE, 0, NULL, r->cert_name, 256);
        CertFreeCertificateContext(cert);
    }
    wchar_t mitigated[32];
    size = sizeof mitigated;
    r->challenge = WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"cf-mitigated", mitigated, &size, NULL) &&
                   !_wcsicmp(mitigated, L"challenge");
    r->body = read_body(request);
    r->reach = r->body ? REACH_OK : REACH_OTHER;
done:
    if (request) { WinHttpSetStatusCallback(request, NULL, 0, 0); WinHttpCloseHandle(request); }
    WinHttpCloseHandle(connection);
}

static Json *fetch_json(const Request *q, int *status) {
    Reply r;
    fetch(q, &r);
    Json *json = r.reach == REACH_OK ? json_parse(r.body) : NULL;
    if (status) *status = r.reach == REACH_OK ? r.status : 0;
    free(r.body);
    return json;
}

static void lower(char *text) {
    for (; *text; text++) if (*text >= 'A' && *text <= 'Z') *text += 32;
}

static void fetch_page(const Request *q, Page *page) {
    Reply r;
    char url[4096] = "";
    fetch(q, &r);
    memset(page, 0, sizeof *page);
    page->reach = r.reach;
    page->status = r.status;
    page->challenge = r.challenge;
    if (r.reach == REACH_OK) {
        WideCharToMultiByte(CP_UTF8, 0, r.location[0] ? r.location : r.url, -1, url, sizeof url, NULL, NULL);
        url[sizeof url - 1] = 0;
        lower(url);
        lower(r.body);
        page->to_https = r.status >= 300 && r.status < 400 && !strncmp(url, "https:", 6);
        read_page(page, r.body, url);
    }
    free(r.body);
}

/* ---------- lower-level measurements ---------- */

static Reach tcp_connect(const char *ip, int port, int timeout) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((u_short)port) };
    u_long nonblocking = 1;
    inet_pton(AF_INET, ip, &to.sin_addr);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return REACH_OTHER;
    ioctlsocket(s, FIONBIO, &nonblocking);
    Reach result = REACH_OK;
    if (connect(s, (struct sockaddr *)&to, sizeof to)) {
        result = REACH_OTHER;
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set good, bad;
            struct timeval wait = { timeout / 1000, timeout % 1000 * 1000 };
            FD_ZERO(&good); FD_ZERO(&bad); FD_SET(s, &good); FD_SET(s, &bad);
            int ready = select(0, NULL, &good, &bad, &wait);
            if (ready == 0) result = REACH_TIMEOUT;
            else if (ready > 0 && FD_ISSET(s, &good)) result = REACH_OK;
            else if (ready > 0) {
                int error = 0, size = sizeof error;
                getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&error, &size);
                result = error == WSAECONNREFUSED ? REACH_REFUSED : error == WSAETIMEDOUT ? REACH_TIMEOUT : REACH_OTHER;
            }
        }
    }
    closesocket(s);
    return result;
}

static int ping(const char *ip) {
    struct in_addr address;
    char data[8] = "istjm", reply[sizeof(ICMP_ECHO_REPLY) + 64];
    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) return 0;
    inet_pton(AF_INET, ip, &address);
    DWORD got = IcmpSendEcho(h, address.s_addr, data, sizeof data, NULL, reply, sizeof reply, 2000);
    int ok = got && ((ICMP_ECHO_REPLY *)reply)->Status == IP_SUCCESS;
    IcmpCloseHandle(h);
    return ok;
}

typedef struct { char ip[MAX_IPS][16]; int count; } Addresses;

static void add_address(Addresses *a, const char *ip) {
    if (a->count < MAX_IPS) snprintf(a->ip[a->count++], 16, "%s", ip);
}

static void my_dns(const char *host, Addresses *a) {
    struct addrinfo want = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *list = NULL;
    a->count = 0;
    if (getaddrinfo(host, NULL, &want, &list)) return;
    for (struct addrinfo *i = list; i; i = i->ai_next) {
        char ip[16];
        if (inet_ntop(AF_INET, &((struct sockaddr_in *)i->ai_addr)->sin_addr, ip, sizeof ip)) add_address(a, ip);
    }
    freeaddrinfo(list);
}

/* An encrypted lookup, which a provider cannot quietly change. */
static TrueDns true_dns(const char *host, Addresses *a) {
    static const struct { const char *server, *path; } SERVERS[] = { { "1.1.1.1", "/dns-query" }, { "8.8.8.8", "/resolve" } };
    a->count = 0;
    for (int i = 0; i < 2; i++) {
        char path[400];
        snprintf(path, sizeof path, "%s?name=%s&type=A", SERVERS[i].path, host);
        Request q = { .host = SERVERS[i].server, .path = path, .port = 443, .https = 1, .headers = L"Accept: application/dns-json" };
        Json *json = fetch_json(&q, NULL);
        int code = (int)json_number(json, "Status", -1);
        const Json *answers = json_get(json, "Answer");
        for (const Json *n = answers ? answers->child : NULL; n; n = n->next) {
            struct in_addr ip;
            if (json_number(n, "type", 0) == 1 && inet_pton(AF_INET, json_text(n, "data"), &ip) == 1) add_address(a, json_text(n, "data"));
        }
        json_free(json);
        if (code == 3) return DNS_MISSING;
        if (code == 0) return a->count ? DNS_FOUND : DNS_NO_IPV4;
    }
    return DNS_FAILED;
}

static MyDns compare_dns(const Addresses *mine, const Addresses *real) {
    int public_seen = 0;
    if (!mine->count) return DNS_NONE;
    for (int i = 0; i < mine->count; i++) {
        struct in_addr ip;
        inet_pton(AF_INET, mine->ip[i], &ip);
        public_seen |= is_public_ipv4(ntohl(ip.s_addr));
        for (int j = 0; j < real->count; j++)
            if (!strcmp(mine->ip[i], real->ip[j])) return DNS_SAME;
    }
    return public_seen ? DNS_DIFFERENT : DNS_FAKE;
}

/* ---------- who is the user's provider ---------- */

static void country_name(const char *cc, char *out, size_t size) {
    wchar_t code[3] = { (wchar_t)cc[0], (wchar_t)cc[1], 0 }, name[64];
    if (cc[0] && GetGeoInfoEx(code, GEO_FRIENDLYNAME, name, 64)) WideCharToMultiByte(CP_UTF8, 0, name, -1, out, (int)size, NULL, NULL);
    else snprintf(out, size, "%s", cc);
}

static void learn_network(void) {
    AcquireSRWLockShared(&network_lock);
    int fresh = network.when && GetTickCount64() - network.when < 10 * 60 * 1000;
    ReleaseSRWLockShared(&network_lock);
    if (fresh) return;

    Request q = { .host = "ipinfo.io", .path = "/json", .port = 443, .https = 1, .headers = L"Accept: application/json" };
    Json *json = fetch_json(&q, NULL);
    const char *org = json_text(json, "org"), *cc = json_text(json, "country");
    AcquireSRWLockExclusive(&network_lock);
    memset(&network, 0, sizeof network);
    if (!strncmp(org, "AS", 2)) {
        network.asn = atoi(org + 2);
        org += strcspn(org, " ");
        if (*org) org++;
    }
    snprintf(network.isp, sizeof network.isp, "%s", org);
    if (cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' && !cc[2]) memcpy(network.cc, cc, 3);
    country_name(network.cc, network.country, sizeof network.country);
    if (network.isp[0]) network.when = GetTickCount64();
    ReleaseSRWLockExclusive(&network_lock);
    json_free(json);
}

void engine_network(char *out, size_t size) {
    learn_network();
    AcquireSRWLockShared(&network_lock);
    snprintf(out, size, "%s%s%s", network.isp, network.isp[0] && network.country[0] ? ", " : "", network.country);
    ReleaseSRWLockShared(&network_lock);
}

/* ---------- site to IP, and IP to site ---------- */

static void add_text(char *out, size_t size, const char *text) {
    size_t used = strlen(out);
    if (used < size) snprintf(out + used, size - used, "%s", text);
}

static void add_owner(const char *ip, char *out, size_t size) {
    char path[64], country[64];
    snprintf(path, sizeof path, "/%s/json", ip);
    Request q = { .host = "ipinfo.io", .path = path, .port = 443, .https = 1, .headers = L"Accept: application/json" };
    Json *json = fetch_json(&q, NULL);
    const char *org = json_text(json, "org"), *cc = json_text(json, "country");
    if (!strncmp(org, "AS", 2) && strchr(org, ' ')) org = strchr(org, ' ') + 1;
    if (org[0]) {
        add_text(out, size, "\r\nServer run by: ");
        add_text(out, size, org);
        if (strlen(cc) == 2) {
            country_name(cc, country, sizeof country);
            add_text(out, size, ", ");
            add_text(out, size, country);
        }
    }
    json_free(json);
}

static void identify_site(const Target *t, char *out, size_t size) {
    struct addrinfo want = { .ai_socktype = SOCK_STREAM }, *list = NULL;
    char first[16] = "", v4[100] = "", v6[120] = "", ip[64];
    int four = 0, six = 0;
    const char *note = "";
    if (!getaddrinfo(t->host, NULL, &want, &list)) {
        for (struct addrinfo *i = list; i; i = i->ai_next) {
            if (i->ai_family == AF_INET && four < 4) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)i->ai_addr)->sin_addr, ip, sizeof ip);
                if (!four) snprintf(first, sizeof first, "%s", ip);
                add_text(v4, sizeof v4, four++ ? ", " : "");
                add_text(v4, sizeof v4, ip);
            } else if (i->ai_family == AF_INET6 && six < 2) {
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)i->ai_addr)->sin6_addr, ip, sizeof ip);
                add_text(v6, sizeof v6, six++ ? ", " : "");
                add_text(v6, sizeof v6, ip);
            }
        }
        freeaddrinfo(list);
    }
    if (!four && !six) {
        Addresses real;
        true_dns(t->host, &real);
        for (int i = 0; i < real.count; i++) {
            add_text(v4, sizeof v4, i ? ", " : "");
            add_text(v4, sizeof v4, real.ip[i]);
        }
        if (real.count) snprintf(first, sizeof first, "%s", real.ip[0]);
        four = real.count;
        note = "  (your own DNS did not give this)";
    }
    if (!four && !six) { snprintf(out, size, "No IP address found for this name."); return; }
    snprintf(out, size, "IP address: %s%s", four ? v4 : v6, note);
    if (four && six) { add_text(out, size, "\r\nIPv6: "); add_text(out, size, v6); }
    if (first[0]) add_owner(first, out, size);
}

static void identify_ip(const Target *t, char *out, size_t size) {
    struct sockaddr_in at = { .sin_family = AF_INET };
    char name[256] = "", cert[256] = "";
    inet_pton(AF_INET, t->host, &at.sin_addr);
    if (getnameinfo((struct sockaddr *)&at, sizeof at, name, sizeof name, NULL, 0, NI_NAMEREQD)) name[0] = 0;
    if (tcp_connect(t->host, 443, 3000) == REACH_OK) {
        Request q = { .host = t->host, .path = "/", .port = 443, .https = 1, .any_cert = 1 };
        Reply r;
        fetch(&q, &r);
        WideCharToMultiByte(CP_UTF8, 0, r.cert_name, -1, cert, sizeof cert, NULL, NULL);
        free(r.body);
    }
    if (!strcmp(cert, t->host)) cert[0] = 0;   /* a certificate for the bare address names nothing new */
    snprintf(out, size, "%s%s", name[0] ? "Server name: " : cert[0] ? "Server name: none registered" : "No name found for this IP address.", name);
    if (cert[0]) { add_text(out, size, "\r\nWebsite on it: "); add_text(out, size, strncmp(cert, "*.", 2) ? cert : cert + 2); }
    add_owner(t->host, out, size);
}

void engine_identify(const Target *t, char *out, size_t size) {
    out[0] = 0;
    if (t->is_ip) identify_ip(t, out, size); else identify_site(t, out, size);
}

/* ---------- testers elsewhere (Globalping) ---------- */

typedef struct { const Target *target; Outside result; StepFn step; void *context; char cc[3]; int asn; HANDLE thread; } OutsideJob;

/* Adds the finished testers in one reply to the totals. */
static void count_testers(const Json *reply, OutsideJob *job, int by_tcp) {
    Outside *o = &job->result;
    const Json *results = json_get(reply, "results");
    int id = S_TESTER;
    memset(o, 0, sizeof *o);
    for (const Json *n = results ? results->child : NULL; n; n = n->next, id++) {
        const Json *probe = json_get(n, "probe"), *result = json_get(n, "result");
        const char *state = json_text(result, "status"), *source = json_text(result, "failureSource");
        const char *cc = json_text(probe, "country");
        char name[160], country[64], detail[160];
        int status = (int)json_number(result, "statusCode", 0);
        int done = !strcmp(state, "finished"), failed = !strcmp(state, "failed");
        if (!done && !failed) continue;
        if (failed && source[0] && strcmp(source, "target")) continue;   /* the tester's own fault */
        int up = by_tcp ? json_number(json_get(result, "stats"), "rcv", 0) > 0 : done && status > 0;
        int clean = up && (by_tcp || status < 400);

        country_name(cc, country, sizeof country);
        snprintf(name, sizeof name, "From %s (%s)", country, json_text(probe, "network"));
        if (!up) snprintf(detail, sizeof detail, "Does not open");
        else if (clean) snprintf(detail, sizeof detail, "Works");
        else snprintf(detail, sizeof detail, "Answers with code %d", status);
        job->step(job->context, id, clean ? STEP_GOOD : up ? STEP_INFO : STEP_BAD, name, detail);

        if (job->cc[0] && !strcmp(cc, job->cc)) {
            if (job->asn && (int)json_number(probe, "asn", 0) == job->asn) continue;   /* same provider as the user */
            if (up) o->home_up++; else o->home_down++;
            o->home_clean += clean;
        } else {
            if (up) o->abroad_up++; else o->abroad_down++;
            o->abroad_clean += clean;
            o->abroad_cert_ok += json_number(json_get(result, "tls"), "authorized", 0) == 1;
        }
    }
}

static int ask_testers(OutsideJob *job, int port, int with_home) {
    const Target *t = job->target;
    int by_tcp = t->is_ip || (port != 443 && port != 80), status = 0;
    char home[64] = "", body[900], path[160], id[80];
    if (with_home && job->cc[0]) snprintf(home, sizeof home, "{\"country\":\"%s\",\"limit\":3},", job->cc);
    int n = snprintf(body, sizeof body, "{\"type\":\"%s\",\"target\":\"%s\",\"locations\":[%s"
        "{\"continent\":\"EU\",\"limit\":1},{\"continent\":\"NA\",\"limit\":1},{\"continent\":\"AS\",\"limit\":1}],\"measurementOptions\":",
        by_tcp ? "ping" : "http", t->host, home);
    if (by_tcp) snprintf(body + n, sizeof body - (size_t)n, "{\"protocol\":\"TCP\",\"port\":%d,\"packets\":2}}", port);
    else snprintf(body + n, sizeof body - (size_t)n, "{\"protocol\":\"%s\",\"port\":%d,\"request\":{\"method\":\"HEAD\",\"path\":\"/\"}}}",
                  port == 443 ? "HTTPS" : "HTTP", port);
    Request q = { .host = "api.globalping.io", .path = "/v1/measurements", .port = 443, .https = 1, .post = body,
                  .headers = L"Content-Type: application/json\r\nAccept: application/json" };
    Json *json = fetch_json(&q, &status);
    if (!status) json = fetch_json(&q, &status);   /* no reply at all: once more */
    snprintf(id, sizeof id, "%s", json_text(json, "id"));
    json_free(json);
    if (status == 422 && home[0]) return ask_testers(job, port, 0);   /* no testers in this country */
    if (!id[0] || strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(id)) return status;

    snprintf(path, sizeof path, "/v1/measurements/%s", id);
    Request poll = { .host = q.host, .path = path, .port = 443, .https = 1, .headers = L"Accept: application/json" };
    for (int i = 0; i < 25; i++) {
        Sleep(1000);
        json = fetch_json(&poll, NULL);
        int finished = json && !strcmp(json_text(json, "status"), "finished");
        if (json) count_testers(json, job, by_tcp);
        json_free(json);
        if (finished) break;
    }
    return 202;
}

static DWORD WINAPI outside_thread(void *data) {
    OutsideJob *job = data;
    int port = job->target->port;
    learn_network();
    AcquireSRWLockShared(&network_lock);
    memcpy(job->cc, network.cc, 3);
    job->asn = network.asn;
    ReleaseSRWLockShared(&network_lock);

    job->step(job->context, S_OUTSIDE, STEP_BUSY, "Asking testers elsewhere", "Waiting for replies");
    int status = ask_testers(job, port ? port : 443, 1);
    if (job->target->is_ip && !port && status == 202 && !job->result.abroad_up) status = ask_testers(job, 80, 1);

    const Outside *o = &job->result;
    int up = o->abroad_up + o->home_up, all = up + o->abroad_down + o->home_down;
    char detail[96];
    if (all) snprintf(detail, sizeof detail, "%d of %d can reach it", up, all);
    else snprintf(detail, sizeof detail, "%s", status == 429 ? "Hourly limit reached, try later" : "No replies");
    job->step(job->context, S_OUTSIDE, all ? STEP_INFO : STEP_BAD, "Asking testers elsewhere", detail);
    return 0;
}

static void outside_begin(OutsideJob *job) {
    if (!job->thread) job->thread = CreateThread(NULL, 0, outside_thread, job, 0, NULL);
}

static void outside_finish(OutsideJob *job, Facts *f) {
    if (!job->thread) return;
    WaitForSingleObject(job->thread, INFINITE);
    CloseHandle(job->thread);
    f->outside = job->result;
}

/* ---------- block or poor route? ---------- */

typedef struct { char ip[16]; int port, ok, bad; StepFn step; void *context; HANDLE thread; } TriesJob;

/* Spread over about 20 seconds, while the testers elsewhere answer, because bad spells come and go. */
static DWORD WINAPI tries_thread(void *data) {
    TriesJob *job = data;
    char detail[64];
    for (int i = 0; i < TRIES; i++) {
        ULONGLONG start = GetTickCount64();
        Reach r = tcp_connect(job->ip, job->port, TRY_MS);
        if (r == REACH_OK || r == REACH_REFUSED) job->ok++; else job->bad++;
        snprintf(detail, sizeof detail, "%d of %d got through", job->ok, i + 1);
        job->step(job->context, S_TRIES, STEP_BUSY, "Trying the connection repeatedly", detail);
        ULONGLONG spent = GetTickCount64() - start;
        if (i < TRIES - 1 && spent < TRY_MS) Sleep((DWORD)(TRY_MS - spent));
    }
    job->step(job->context, S_TRIES, !job->bad ? STEP_GOOD : job->ok ? STEP_INFO : STEP_BAD, "Trying the connection repeatedly", detail);
    return 0;
}

static void tries_begin(TriesJob *job, const char *ip, int port) {
    snprintf(job->ip, sizeof job->ip, "%s", ip);
    job->port = port;
    job->thread = CreateThread(NULL, 0, tries_thread, job, 0, NULL);
}

static void tries_finish(TriesJob *job, Facts *f) {
    if (!job->thread) return;
    WaitForSingleObject(job->thread, INFINITE);
    CloseHandle(job->thread);
    f->tries_ok = job->ok;
    f->tries_bad = job->bad;
}

/* ---------- the check itself ---------- */

static const char *reach_text(Reach reach) {
    switch (reach) {
    case REACH_OK: return "Works";
    case REACH_TIMEOUT: return "No answer";
    case REACH_REFUSED: return "Connection refused";
    case REACH_CUT: return "Connection cut off";
    case REACH_BAD_CERT: return "Certificate is not valid";
    case REACH_TLS: return "No secure connection";
    case REACH_NO_DNS: return "Address not found";
    default: return "Failed";
    }
}

static void page_step(StepFn step, void *context, int id, const char *name, const Page *p) {
    char detail[96];
    if (p->reach != REACH_OK) snprintf(detail, sizeof detail, "%s", reach_text(p->reach));
    else if (p->geo_notice) snprintf(detail, sizeof detail, "Says it is not available here");
    else if (p->isp_notice && id == S_PLAIN) snprintf(detail, sizeof detail, "Shows a \"blocked\" notice");
    else if (p->status >= 400) snprintf(detail, sizeof detail, "Answers with code %d", p->status);
    else snprintf(detail, sizeof detail, "Works");
    int good = p->reach == REACH_OK && p->status < 400 && !p->geo_notice;
    step(context, id, good ? STEP_GOOD : p->reach == REACH_OK ? STEP_INFO : STEP_BAD, name, detail);
}

static int is_online(void) {
    static const char *const SERVERS[] = { "1.1.1.1", "8.8.8.8", "9.9.9.9" };
    for (int i = 0; i < 3; i++)
        if (tcp_connect(SERVERS[i], 443, 3000) == REACH_OK) return 1;
    /* Windows' own test page, for networks that hide those servers. */
    Request q = { .host = "www.msftconnecttest.com", .path = "/connecttest.txt", .port = 80, .proxy = 1 };
    Reply r;
    fetch(&q, &r);
    int ok = r.reach == REACH_OK && strstr(r.body, "Microsoft Connect Test");
    free(r.body);
    return ok;
}

static void check_ip(const Target *t, Facts *f, OutsideJob *job, TriesJob *tries, StepFn step, void *context) {
    int ports[2] = { t->port ? t->port : 443, 80 };
    char name[64];
    f->tcp = REACH_TIMEOUT;
    for (int i = 0; i < (t->port ? 1 : 2) && f->tcp != REACH_OK; i++) {
        snprintf(name, sizeof name, "Connecting on port %d", ports[i]);
        step(context, S_CONNECT + i * 100, STEP_BUSY, name, "Trying");
        Reach r = tcp_connect(t->host, ports[i], CONNECT_MS);
        step(context, S_CONNECT + i * 100, r == REACH_OK ? STEP_GOOD : STEP_BAD, name, reach_text(r));
        if (r == REACH_OK || r == REACH_REFUSED) f->tcp = r;
    }
    if (f->tcp == REACH_OK) return;
    outside_begin(job);
    if (f->tcp != REACH_REFUSED) tries_begin(tries, t->host, ports[0]);
    step(context, S_PING, STEP_BUSY, "Pinging the server", "Trying");
    f->ping = ping(t->host);
    step(context, S_PING, f->ping ? STEP_GOOD : STEP_INFO, "Pinging the server", f->ping ? "It answers" : "No answer (many servers ignore pings)");
}

static void check_site(const Target *t, Facts *f, OutsideJob *job, TriesJob *tries, StepFn step, void *context) {
    int port = t->port ? t->port : 443;
    Addresses mine, real;
    char detail[128];
    f->own_port = t->port != 0 && t->port != 443;

    step(context, S_MY_DNS, STEP_BUSY, "Finding the address (your DNS)", "Looking up");
    my_dns(t->host, &mine);
    step(context, S_MY_DNS, mine.count ? STEP_GOOD : STEP_BAD, "Finding the address (your DNS)", mine.count ? mine.ip[0] : "Not found");

    Request normal = { .host = t->host, .path = "/", .port = port, .https = 1, .follow = 1, .proxy = 1 };
    step(context, S_OPEN, STEP_BUSY, "Opening the site", "Trying");
    fetch_page(&normal, &f->normal);
    page_step(step, context, S_OPEN, "Opening the site", &f->normal);
    if (f->normal.reach == REACH_OK) {
        if (f->normal.status == 403 || f->normal.status >= 500) outside_begin(job);
        return;
    }
    if (!f->online) return;

    step(context, S_TRUE_DNS, STEP_BUSY, "Finding the address (trusted DNS)", "Looking up");
    f->true_dns = true_dns(t->host, &real);
    step(context, S_TRUE_DNS, f->true_dns == DNS_FOUND ? STEP_GOOD : STEP_BAD, "Finding the address (trusted DNS)",
         f->true_dns == DNS_FOUND ? real.ip[0] : f->true_dns == DNS_MISSING ? "No such name exists" :
         f->true_dns == DNS_NO_IPV4 ? "No IPv4 address" : "Lookup failed");
    f->my_dns = compare_dns(&mine, &real);
    if (f->true_dns == DNS_MISSING) return;
    outside_begin(job);
    if (f->true_dns != DNS_FOUND) return;

    const char *ip = real.ip[0];
    f->tcp = REACH_TIMEOUT;
    step(context, S_CONNECT, STEP_BUSY, "Connecting to the real server", "Trying");
    for (int i = 0; i < real.count && f->tcp != REACH_OK; i++) {
        Reach r = tcp_connect(real.ip[i], port, CONNECT_MS);
        if (r == REACH_OK) ip = real.ip[i];
        if (r == REACH_OK || r == REACH_REFUSED) f->tcp = r;
    }
    step(context, S_CONNECT, f->tcp == REACH_OK ? STEP_GOOD : STEP_BAD, "Connecting to the real server", reach_text(f->tcp));

    f->direct.reach = f->tcp;
    if (f->tcp == REACH_OK) {
        Request direct = { .host = t->host, .path = "/", .port = port, .https = 1, .pin = ip };
        step(context, S_DIRECT, STEP_BUSY, "Opening the site at that server", "Trying");
        fetch_page(&direct, &f->direct);
        page_step(step, context, S_DIRECT, "Opening the site at that server", &f->direct);
        if (f->direct.reach == REACH_OK) {
            Addresses again = mine;
            if (!mine.count) {   /* perhaps the lookup was lost, not refused */
                my_dns(t->host, &again);
                f->my_dns = compare_dns(&again, &real);
            }
            if (again.count) {   /* perhaps only a hiccup: try the normal way once more */
                Reach before = f->normal.reach;
                fetch_page(&normal, &f->normal);
                f->second_try = f->normal.reach == REACH_OK && before != REACH_BAD_CERT;
                page_step(step, context, S_OPEN, "Opening the site", &f->normal);
            }
            return;
        }
        if (f->direct.reach == REACH_CUT || f->direct.reach == REACH_TIMEOUT) {
            Request other = { .host = "example.com", .path = "/", .port = port, .https = 1, .pin = ip, .any_cert = 1 };
            Reply r;
            step(context, S_NAME, STEP_BUSY, "Same server, a different name", "Trying");
            fetch(&other, &r);
            free(r.body);
            f->name_cut = r.reach == REACH_OK || r.reach == REACH_TLS || r.reach == REACH_BAD_CERT;
            if (f->name_cut) {   /* must fail again with the real name, or it was only bad luck */
                fetch_page(&direct, &f->direct);
                f->name_cut = f->direct.reach == REACH_CUT || f->direct.reach == REACH_TIMEOUT;
            }
            snprintf(detail, sizeof detail, "%s", f->name_cut ? "Gets through, so this name is being cut" :
                     r.reach == REACH_OK ? "Gets through" : reach_text(r.reach));
            step(context, S_NAME, STEP_INFO, "Same server, a different name", detail);
        }
    }
    tries_begin(tries, ip, port);
    Request plain = { .host = t->host, .path = "/", .port = f->own_port ? port : 80, .pin = ip };
    step(context, S_PLAIN, STEP_BUSY, "Trying without encryption (http)", "Trying");
    fetch_page(&plain, &f->plain);
    page_step(step, context, S_PLAIN, "Trying without encryption (http)", &f->plain);
}

void engine_check(const Target *t, StepFn step, void *context, Answer *answer) {
    Facts f = { 0 };
    OutsideJob job = { .target = t, .step = step, .context = context };
    TriesJob tries = { .step = step, .context = context };
    f.is_ip = t->is_ip;

    step(context, S_INTERNET, STEP_BUSY, "Your internet connection", "Checking");
    f.online = is_online();
    step(context, S_INTERNET, f.online ? STEP_GOOD : STEP_BAD, "Your internet connection", f.online ? "Works" : "No internet");
    if (t->is_ip) { if (f.online) check_ip(t, &f, &job, &tries, step, context); }
    else check_site(t, &f, &job, &tries, step, context);
    outside_finish(&job, &f);
    tries_finish(&tries, &f);

    AcquireSRWLockShared(&network_lock);
    snprintf(f.isp, sizeof f.isp, "%s", network.isp);
    snprintf(f.country, sizeof f.country, "%s", network.country);
    ReleaseSRWLockShared(&network_lock);
    judge(&f, answer);
}
