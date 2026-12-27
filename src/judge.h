/* Turns measurements into an answer. No networking here, so every rule can be tested. */
#ifndef ISTJM_JUDGE_H
#define ISTJM_JUDGE_H

typedef enum {
    V_OPEN,      /* works from here */
    V_ISP,       /* blocked by the internet provider (or something else on this network) */
    V_REGION,    /* not allowed in this country or region */
    V_BLOCKED,   /* blocked for this user, but by whom cannot be told */
    V_DOWN,      /* down for everyone */
    V_SHAKY,     /* not blocked: some connections get through and some do not */
    V_NOSITE,    /* the name does not exist */
    V_OFFLINE,   /* this computer has no internet */
    V_UNCLEAR
} Verdict;

typedef enum { REACH_NOT_TRIED, REACH_OK, REACH_TIMEOUT, REACH_REFUSED, REACH_CUT, REACH_BAD_CERT, REACH_TLS, REACH_NO_DNS, REACH_OTHER } Reach;

typedef struct {
    Reach reach;
    int status;        /* HTTP status when reach is REACH_OK */
    int geo_notice;    /* the page says it is not available in this country */
    int isp_notice;    /* the page is a "this site has been blocked" notice */
    int challenge;     /* the site is asking the visitor to prove they are human */
    int to_https;      /* plain http only sends the visitor on to https */
} Page;

typedef enum { DNS_NONE, DNS_FAKE, DNS_SAME, DNS_DIFFERENT } MyDns;
typedef enum { DNS_FAILED, DNS_FOUND, DNS_MISSING, DNS_NO_IPV4 } TrueDns;

typedef struct {
    int abroad_up, abroad_down;   /* testers in other countries */
    int abroad_clean;             /* ... that got a normal page (status below 400) */
    int abroad_cert_ok;           /* ... that saw a valid certificate */
    int home_up, home_down;       /* testers in this country, on other providers */
    int home_clean;
} Outside;

typedef struct {
    int is_ip, online;
    int own_port;       /* the user named a port, so http there is as good as https */
    MyDns my_dns;
    TrueDns true_dns;
    Page normal;        /* opened the way a browser would */
    Page direct;        /* opened at the address given by the trusted DNS */
    Page plain;         /* http at that address */
    Reach tcp;          /* bare connection to that address (or the IP being checked) */
    int tries_ok, tries_bad;   /* repeated connections: a block fails every time, a poor route only sometimes */
    int second_try;     /* the site opened normally, but only on the second try */
    int ping;           /* IP checks: the server answered a ping */
    int name_cut;       /* the connection survives with another name, but not with this one */
    Outside outside;
    char isp[96], country[64];
} Facts;

typedef struct {
    Verdict verdict;
    int likely;         /* 1 = strong evidence, but not proof */
    char title[96];
    char why[512];
    char advice[256];
} Answer;

void judge(const Facts *f, Answer *a);

/* Reading a page for tell-tale wording. body and url must already be lower case. */
void read_page(Page *page, const char *body, const char *final_url);

/* 1 if this IPv4 address (host byte order) can be a real public site. */
int is_public_ipv4(unsigned ip);

#endif
