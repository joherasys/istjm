#include "judge.h"
#include <stdio.h>
#include <string.h>

int is_public_ipv4(unsigned ip) {
    unsigned a = ip >> 24, b = ip >> 16 & 255, c = ip >> 8 & 255;
    if (a == 0 || a == 10 || a == 127 || a >= 224) return 0;
    if (a == 100 && b >= 64 && b < 128) return 0;
    if (a == 169 && b == 254) return 0;
    if (a == 172 && b >= 16 && b < 32) return 0;
    if (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) return 0;
    if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) return 0;
    if (a == 203 && b == 0 && c == 113) return 0;
    return 1;
}

static int has_any(const char *text, const char *const *phrases) {
    for (; *phrases; phrases++)
        if (strstr(text, *phrases)) return 1;
    return 0;
}

static const char *const GEO_TEXT[] = {
    "available in your country", "available in your region", "available in your location",
    "available in your area", "supported in your country", "supported in your region",
    "banned the country or region", "block access from your country", "blocked in your country",
    "accessible from your country", "accessible in your country", "access from your country",
    "unsupported_country", "available from your country", "available from your location", NULL };

static const char *const GEO_URL[] = {
    "available-in-your", "available-in-region", "unavailable-in-", "geoblock", "geo-block",
    "region-block", "unsupported-country", "unsupported-region", NULL };

static const char *const ISP_TEXT[] = {
    "site has been blocked", "website has been blocked", "page has been blocked", "domain has been blocked",
    "site is blocked", "website is blocked", "access to this site has been", "access to this website has been",
    "blocked by order", "blocked by court", "blocked by your isp", "blocked by your internet",
    "blocked by your network", "prohibited by the communications", NULL };

void read_page(Page *page, const char *body, const char *final_url) {
    if (page->reach != REACH_OK) return;
    page->isp_notice = has_any(body, ISP_TEXT);
    page->geo_notice = has_any(final_url, GEO_URL);
    if (page->geo_notice) return;
    if (page->status >= 400) {
        page->geo_notice = page->status == 451 || has_any(body, GEO_TEXT);
        return;
    }
    /* A normal page may mention countries in passing, so only its title counts. */
    const char *start = strstr(body, "<title"), *end = start ? strstr(start, "</title") : NULL;
    if (end) {
        char title[256];
        snprintf(title, sizeof title, "%.*s", (int)(end - start), start);
        page->geo_notice = has_any(title, GEO_TEXT);
    }
}

static const char *const TITLES[] = {
    "It works from here", "Blocked by your internet provider", "Not allowed in your country or region",
    "Blocked for you", "Down for everyone", "Poor connection to this site", "No such site", "You are offline", "Not sure" };

static const char *const LIKELY_TITLES[] = {
    "It works from here", "Probably blocked by your internet provider",
    "Probably not allowed in your country or region", "Probably blocked for you",
    "Probably down for everyone", "Poor connection to this site", "No such site", "You are offline", "Not sure" };

static const char *const ADVICE[] = {
    "If it still will not open in your browser, clear the browser's cache or try another browser.",
    "Retrying will not help. The site itself is fine. Ask your provider, or compare on another network such as a phone hotspot.",
    "Retrying will not help. The site is running, but not for visitors from where you are.",
    "Retrying will not help. The site itself is running. Compare on another network, such as a phone hotspot.",
    "It is not your internet. Try again later, or watch the site to be told when it is back.",
    "Not blocked. Trying again may work. If it keeps happening, report it to your provider.",
    "Check the spelling of the address.",
    "Check your Wi-Fi, cable or data bundle, then try again.",
    "Try again in a few minutes, or compare on another network." };

static void answer(Answer *a, Verdict verdict, int likely, const char *why) {
    a->verdict = verdict;
    a->likely = likely;
    snprintf(a->title, sizeof a->title, "%s", (likely ? LIKELY_TITLES : TITLES)[verdict]);
    snprintf(a->why, sizeof a->why, "%s", why);
    snprintf(a->advice, sizeof a->advice, "%s", ADVICE[verdict]);
}

/* The site cannot be reached from here: use the outside testers to say whose fault it is. */
static void judge_unreachable(const Facts *f, Answer *a) {
    const Outside *o = &f->outside;
    const char *isp = f->isp[0] ? f->isp : "your provider";
    const char *country = f->country[0] ? f->country : "your country";
    char why[512];
    int abroad = o->abroad_up + o->abroad_down;
    int abroad_works = o->abroad_up * 2 > abroad;

    if (f->tries_ok && f->tries_bad && (abroad_works || !abroad)) {
        snprintf(why, sizeof why, "Only %d of %d connections got through. The route from %s to this site is losing data.",
                 f->tries_ok, f->tries_ok + f->tries_bad, isp);
        answer(a, V_SHAKY, 0, why);
    } else if (o->home_up > o->home_down) {
        snprintf(why, sizeof why, "It opens on other internet providers in %s, but not on yours (%s). %s", country, isp,
                 f->name_cut ? "The connection is cut only when this site's name is used."
                             : "Your provider is either blocking it or has a fault on the way to it.");
        answer(a, V_ISP, 1, why);
    } else if (!abroad) {
        answer(a, V_UNCLEAR, 0, "It does not open from here, but testers in other countries could not be asked, "
                                "so it may be blocked or just down.");
    } else if (!abroad_works) {
        snprintf(why, sizeof why, "It failed from here and for %d of %d testers in other countries.", o->abroad_down, abroad);
        answer(a, V_DOWN, abroad < 2 || o->abroad_up > 0, why);
        if (f->is_ip)
            snprintf(a->advice, sizeof a->advice, "The server may use another port. If you know it, add it, like 1.2.3.4:8080.");
    } else if (o->home_down > o->home_up) {
        snprintf(why, sizeof why, "It opens in other countries, but fails on your provider and on others in %s too.", country);
        answer(a, V_REGION, 1, why);
    } else if (f->name_cut) {
        snprintf(why, sizeof why, "It opens in other countries. On %s the connection is cut only when this site's name is used, "
                 "which is how providers block sites.", isp);
        answer(a, V_ISP, 1, why);
    } else {
        snprintf(why, sizeof why, "It opens in other countries but not on %s. Either the provider blocks it, "
                 "or the site refuses visitors from %s.", isp, country);
        answer(a, V_BLOCKED, 1, why);
    }
}

static void judge_opened(const Facts *f, Answer *a) {
    const Page *p = &f->normal;
    const Outside *o = &f->outside;
    int abroad_clean = o->abroad_clean * 2 > o->abroad_up + o->abroad_down;
    char why[256];

    if (p->geo_notice) {
        answer(a, V_REGION, 0, p->status == 451
               ? "The site answered that it is not available here for legal reasons (code 451)."
               : "The site itself answers that it is not available where you are.");
    } else if (p->challenge) {
        answer(a, V_OPEN, 0, "The site is up. It is asking visitors to prove they are human, which a browser can do.");
    } else if (p->status >= 500) {
        if (abroad_clean) {
            snprintf(why, sizeof why, "The site can be reached, but shows you an error (code %d) that other countries do not get.", p->status);
            answer(a, V_UNCLEAR, 0, why);
        } else {
            snprintf(why, sizeof why, "The site can be reached, but its server is failing (error code %d). You are not blocked.", p->status);
            answer(a, V_DOWN, o->abroad_up + o->abroad_down == 0, why);
        }
    } else if (p->status == 403 && abroad_clean && o->home_clean == 0) {
        answer(a, V_REGION, 1, "The site refuses you (code 403) but opens normally for testers in other countries.");
    } else if (p->status == 403) {
        answer(a, V_OPEN, 0, "The site is up and you can reach it. It refused this automatic check (code 403), "
                             "but a browser may be let in.");
    } else if (f->second_try) {
        answer(a, V_SHAKY, 0, "The site opened, but only on the second try. Your connection to it is not steady.");
    } else {
        answer(a, V_OPEN, 0, "The site is up and answers normally on your connection.");
    }
}

static void judge_ip(const Facts *f, Answer *a) {
    if (f->tcp == REACH_OK)
        answer(a, V_OPEN, 0, "The server answers on your connection. It is not blocked.");
    else if (f->outside.abroad_up <= f->outside.abroad_down && (f->ping || f->tcp == REACH_REFUSED)) {
        answer(a, V_OPEN, 0, "You are not blocked: the server itself answers you. There is just no service open on that port.");
        snprintf(a->title, sizeof a->title, "The server is on, but nothing is running there");
        snprintf(a->advice, sizeof a->advice, "If you know the right port, add it, like 1.2.3.4:8080.");
    } else
        judge_unreachable(f, a);
}

void judge(const Facts *f, Answer *a) {
    char why[512];
    const char *isp = f->isp[0] ? f->isp : "your provider";
    memset(a, 0, sizeof *a);

    if (!f->is_ip && f->normal.reach == REACH_OK) { judge_opened(f, a); return; }
    if (!f->online) { answer(a, V_OFFLINE, 0, "Nothing on the internet answers, so no site can be tested."); return; }
    if (f->is_ip) { judge_ip(f, a); return; }

    if (f->true_dns == DNS_MISSING) {
        if (f->my_dns == DNS_NONE) answer(a, V_NOSITE, 0, "Nobody has a site at this name.");
        else answer(a, V_UNCLEAR, 0, "Only your own network knows this name, and it does not answer.");
        return;
    }
    if (f->direct.reach == REACH_OK) {
        /* Big sites have many addresses, so a different one is only suspicious if something wrong answers there. */
        if (f->my_dns == DNS_SAME || (f->my_dns == DNS_DIFFERENT && f->normal.reach != REACH_BAD_CERT &&
                                      f->normal.reach != REACH_REFUSED && f->normal.reach != REACH_TLS)) {
            answer(a, V_UNCLEAR, 0, "The site is up and answers when contacted directly, but not the normal way. "
                                    "Security software, a proxy or a brief fault may be the cause.");
            return;
        }
        snprintf(why, sizeof why, f->my_dns == DNS_NONE
                 ? "The site is up, but the address lookup (DNS) used by %s refuses to say where it is."
                 : "The site is up, but the address lookup (DNS) used by %s sends you to the wrong place.", isp);
        answer(a, V_ISP, f->my_dns == DNS_DIFFERENT, why);
        return;
    }
    if (f->plain.reach == REACH_OK && f->plain.isp_notice) {
        answer(a, V_ISP, 1, "A \"this site has been blocked\" notice appears instead of the site.");
        return;
    }
    if (f->plain.reach == REACH_OK && !f->plain.to_https &&
        (f->direct.reach == REACH_REFUSED || (f->own_port && f->plain.status != 400))) {
        if (f->plain.geo_notice) answer(a, V_REGION, 0, "The site itself answers that it is not available where you are.");
        else if (f->plain.status >= 500) answer(a, V_DOWN, 1, "The site can be reached, but its server is failing.");
        else answer(a, V_OPEN, 0, "The site is up. It only offers an unencrypted (http) page.");
        return;
    }
    if (f->direct.reach == REACH_BAD_CERT) {
        if (f->outside.abroad_cert_ok) {
            snprintf(why, sizeof why, "Something on the way answers in place of the real site. Other countries reach the real one. "
                     "It may be %s, or security software on this computer.", isp);
            answer(a, V_ISP, 1, why);
        } else {
            answer(a, V_UNCLEAR, 0, "The site answers, but its security certificate is not valid, so browsers refuse it. "
                                    "This is usually the site owner's mistake, not a block.");
            snprintf(a->title, sizeof a->title, "The site has a certificate problem");
            snprintf(a->advice, sizeof a->advice, "Do not enter passwords there. Wait for the owner to fix it.");
        }
        return;
    }
    if (f->direct.reach == REACH_TLS && !f->outside.abroad_cert_ok) {
        answer(a, V_UNCLEAR, 0, "The site answers, but could not agree on a secure connection. This is usually a fault on the site.");
        return;
    }
    judge_unreachable(f, a);
}
