// SPDX-License-Identifier: GPL-3.0-only

package helium314.keyboard.latin.utils

import java.net.URLDecoder
import java.util.Locale

/**
 * Strips tracking query parameters, known tracking fragments, Amazon/IMDb path refs,
 * and common redirect wrappers from URLs found in text.
 */
object LinkSanitizer {

    private const val MAX_UNWRAP_DEPTH = 3

    private val URL_REGEX = Regex("""(?i)\b(?:https?://|www\.)[^\s<>"{}|\\^`]+""")
    private val PATH_REF_REGEX = Regex("""(?i)/ref=[^/?#]*(?:/\d{3}-\d{7}-\d{7})?$""")
    private val GOOGLE_HOST_REGEX = Regex("""(?:^|\.)google\.(?:[a-z]{2,3}|(?:co|com)\.[a-z]{2})$""")
    private val AMAZON_HOST_REGEX = Regex("""(?:^|\.)amazon\.(?:[a-z]{2,3}|(?:co|com)\.[a-z]{2})$""")
    private val EBAY_HOST_REGEX = Regex("""(?:^|\.)ebay\.(?:[a-z]{2,3}|(?:co|com)\.[a-z]{2})$""")
    private val ALIEXPRESS_HOST_REGEX = Regex("""(?:^|\.)aliexpress\.(?:[a-z]{2,3}|(?:co|com)\.[a-z]{2})$""")
    private val PINTEREST_HOST_REGEX = Regex("""(?:^|\.)pinterest\.(?:[a-z]{2,3}|(?:co|com)\.[a-z]{2})$""")
    private val INSTAGRAM_CONTENT_PATH_REGEX = Regex(
        """(?i)^/(?:(?:[a-z0-9._]+/)?(?:p|reel|reels|tv)/[a-z0-9._-]+|stories/[a-z0-9._-]+(?:/[a-z0-9._-]+)?|share/[a-z0-9._/-]+)/?$""",
    )
    private val INSTAGRAM_PROFILE_PATH_REGEX = Regex(
        """(?i)^/([a-z0-9._]+)(?:/(?:reels|tagged|reposts|saved|following|followers|channel))?/?$""",
    )

    private val GLOBAL_TRACKING_PREFIXES = listOf(
        "utm_",
        "hsa_",
        "pk_",
        "mtm_",
        "piwik_",
        "itm_",
        "oly_",
        "vero_",
        "mc_",
        "ns_",
        "at_",
        "pd_rd_",
        "pf_rd_",
    )

    private val GLOBAL_TRACKING_PARAMS = hashSetOf(
        // Google Analytics / Ads
        "_ga", "_gl", "_gac",
        "ga_source", "ga_medium", "ga_term", "ga_content", "ga_campaign", "ga_place",
        "gclid", "gclsrc", "dclid", "gbraid", "wbraid",
        // Meta / Facebook / Instagram
        "fbclid", "fb_action_ids", "fb_action_types", "fb_source", "fb_ref",
        "igshid", "igsh",
        // X / Twitter, Microsoft, TikTok, Yandex, LinkedIn, Pinterest
        "twclid", "msclkid", "ttclid", "yclid", "_openstat", "li_fat_id", "epik",
        // Email marketing / CRM / Analytics
        "_hsenc", "_hsmi", "hsctatracking", "hslang",
        "mkt_tok", "vgo_ee", "dm_i", "ck_subscriber_id",
        "ml_subscriber", "ml_subscriber_hash",
        "elqtrackid", "elqtrack", "elq", "elqaid", "elqat", "elqcampaignid",
        "adobe_mc", "adobe_mc_sdid", "adobe_mc_ref",
        "sc_src", "sc_lid", "sc_uid", "sc_llid", "sc_eh", "sc_customer", "sc_campaign",
        "ss_source", "ss_campaign_id", "ss_campaign_name", "ss_campaign_sent_date", "ss_email_id",
        "om_rid", "om_mid", "om_cmpgn",
        // Affiliate / Ad networks / Misc campaign tracking
        "s_kwcid", "s_cid", "ef_id", "cmpid", "icid", "ocid", "ncid", "sr_share",
        "wickedid", "zanpid", "rb_clickid", "ndclid", "ko_click_id", "scid",
        "se_activity_id", "irclickid", "irgwc", "cjdata", "cjevent", "awc",
        "wt_mc", "wt_zmc", "wt_t", "wt.mc_id", "wt.tsrc", "wt.z_l",
        "xtor", "xtref", "guccounter", "guce_referrer", "guce_referrer_sig",
        "ref_src", "ref_url",
        "spm", "scm", "aff_fcid", "aff_fsk", "aff_platform", "aff_trace_key",
        "mkevt", "mkcid", "mkrid", "campid", "toolid", "customid", "mkpid",
        "uls_trackid",
    )

    private val TRACKING_FRAGMENT_PREFIXES = listOf(
        "#utm_",
        "#fbclid=",
        "#gclid=",
        "#igshid=",
        "#igsh=",
        "#mc_cid=",
        "#mc_eid=",
        "#_hsenc=",
        "#_hsmi=",
        "#mkt_tok=",
        "#xtor=",
        "#s_kwcid=",
        "#cmpid=",
        "#echobox=",
    )

    private val YOUTUBE_PARAMS = hashSetOf(
        "si", "feature", "pp", "kw", "ab_channel", "app",
        "embeds_referring_euri", "embeds_referring_origin", "source_ve_path",
    )

    private val TWITTER_PARAMS = hashSetOf(
        "s", "t", "ref_src", "ref_url", "src", "mx", "ct",
    )

    private val SPOTIFY_PARAMS = hashSetOf(
        "si", "nd", "dlsi", "context", "pt", "sp_cid",
    )

    private val INSTAGRAM_PARAMS = hashSetOf(
        "igsh", "igshid", "igsi", "ig_rid", "ig_mid",
        "stkn", "xtok", "srtk", "vrfl", "psln", "exln", "dlrf", "obrf",
        "__tn__",
    )

    private val INSTAGRAM_ALLOWED_PARAMS = hashSetOf(
        "img_index", "hl", "locale",
    )

    private val INSTAGRAM_RESERVED_PATHS = hashSetOf(
        "accounts", "explore", "direct", "oauth", "api", "challenge", "developer",
        "legal", "about", "press", "session", "emails", "share", "web", "directory",
        "ar", "audio", "lite", "graphql", "reel", "reels", "p", "tv", "stories", "s",
        "static", "ajax", "login", "signup", "privacy", "terms", "help", "support",
        "blog", "download", "shop",
    )

    private val THREADS_PARAMS = hashSetOf(
        "xmt", "slof",
    )

    private val FACEBOOK_PARAMS = hashSetOf(
        "mibextid", "ref", "refid", "fref", "hc_ref", "hc_location",
        "notif_id", "notif_t", "acontext", "paipv", "eav", "rdid",
    )

    private val REDDIT_PARAMS = hashSetOf(
        "share_id", "rdt", "ref", "ref_source", "ref_campaign",
        "correlation_id", "chainedposts",
    )

    private val TIKTOK_PARAMS = hashSetOf(
        "_t", "_r", "is_from_webapp", "sender_device", "sender_web_id", "web_id",
        "tt_from", "tt_medium", "u_code", "share_app_id", "share_item_id",
        "share_link_id", "checksum", "sec_user_id", "social_author_id",
        "enable_checksum", "enter_from", "enter_method", "is_copy_url",
        "referer_url", "referer_video_id",
    )

    private val AMAZON_PARAMS = hashSetOf(
        "tag", "linkcode", "linkid", "ascsubtag", "asc_campaign", "asc_refurl",
        "asc_source", "ref_", "qid", "sr", "crid", "sprefix", "dib", "dib_tag",
        "content-id", "cv_ct_cx", "cv_ct_id", "cv_ct_pg", "cv_ct_wn",
        "keywords", "social_share", "starsleft", "skiptwisterog", "dchild",
        "rnid", "sp_csd", "encoding", "_encoding", "ie", "camp", "creative",
        "creativeasin",
    )

    private val EBAY_PARAMS = hashSetOf(
        "amdata", "_trksid", "_trkparms", "_from", "rt", "itmprp", "itmmeta",
    )

    private val ALIEXPRESS_PARAMS = hashSetOf(
        "terminal_id", "algo_pvid", "algo_exp_id", "pdp_npi", "pdp_ext_f",
        "curpageid", "utparam-url", "gatewayadapt", "srcsns", "spreadtype",
        "biztype", "social_params", "businesscode", "aff_short_key",
    )

    private val LINKEDIN_PARAMS = hashSetOf(
        "trk", "trkinfo", "lipi", "lici", "licu", "midtoken", "midsig",
        "ebp", "refid", "trackingid", "original_referer", "originalsubdomain", "rcm",
    )

    private val SUBSTACK_PARAMS = hashSetOf(
        "r", "triedredirect", "isfreemail",
    )

    private val MEDIUM_PARAMS = hashSetOf(
        "source",
    )

    private val GOOGLE_SEARCH_PARAMS = hashSetOf(
        "ved", "ei", "gs_lcp", "gs_lcrp", "sclient", "sourceid", "oq", "aqs",
        "rlz", "uact", "sca_esv", "sca_upv", "fbs", "gs_ssp", "sxsrf",
        "bih", "biw", "dpr", "prmd", "sa", "usg", "sei",
    )

    private val BING_PARAMS = hashSetOf(
        "cvid", "form", "pq", "sc", "sk", "sp", "qs", "ghacc", "ghpl", "ghsh", "pc",
    )

    private val WIKIPEDIA_PARAMS = hashSetOf(
        "wprov",
    )

    private val IMDB_PARAMS = hashSetOf(
        "ref_",
    )

    private val PINTEREST_PARAMS = hashSetOf(
        "invite_code", "sender", "sfo",
    )

    private val SOUNDCLOUD_PARAMS = hashSetOf(
        "si", "ref",
    )

    private val APPLE_MEDIA_PARAMS = hashSetOf(
        "itsct", "itscg", "ls", "app", "at", "ct", "mt",
    )

    private val ETSY_PARAMS = hashSetOf(
        "click_key", "click_sum", "ga_order", "ga_search_type", "ga_view_type",
        "ga_search_query", "ref", "pro", "sts", "organic_search_click",
        "dd_referrer", "external", "rec_type", "bes", "frs",
    )

    @JvmStatic
    fun sanitize(text: String): String {
        if (text.isEmpty()) return text
        if (!text.contains("http://", ignoreCase = true)
            && !text.contains("https://", ignoreCase = true)
            && !text.contains("www.", ignoreCase = true)
        ) {
            return text
        }
        return URL_REGEX.replace(text) { match ->
            val raw = match.value
            val (url, trailing) = splitTrailingPunctuation(raw)
            val cleaned = sanitizeUrl(url, 0)
            cleaned + trailing
        }
    }

    private fun sanitizeUrl(url: String, depth: Int): String {
        if (depth >= MAX_UNWRAP_DEPTH) return url

        val hashIndex = url.indexOf('#')
        val beforeHash = if (hashIndex >= 0) url.substring(0, hashIndex) else url
        val fragment = if (hashIndex >= 0) url.substring(hashIndex) else ""

        val queryIndex = beforeHash.indexOf('?')
        val base = if (queryIndex >= 0) beforeHash.substring(0, queryIndex) else beforeHash
        val query = if (queryIndex >= 0) beforeHash.substring(queryIndex + 1) else ""

        val (host, path) = extractHostAndPath(base)

        if (query.isNotEmpty()) {
            unwrapRedirect(host, path, query)?.let { return sanitizeUrl(it, depth + 1) }
        }

        val cleanedBase = cleanPath(host, base, path)
        val cleanedQuery = cleanQuery(host, path, query)
        val cleanedFragment = cleanFragment(fragment)

        if ((cleanedBase == base) && (cleanedQuery == query) && (cleanedFragment == fragment)) {
            return url
        }

        val sb = StringBuilder(url.length)
        sb.append(cleanedBase)
        if (cleanedQuery.isNotEmpty()) {
            sb.append('?').append(cleanedQuery)
        }
        sb.append(cleanedFragment)
        return sb.toString()
    }

    private fun extractHostAndPath(base: String): Pair<String, String> {
        val schemeEnd = base.indexOf("://")
        val authorityStart = if (schemeEnd >= 0) schemeEnd + 3 else 0
        val pathStart = base.indexOf('/', authorityStart)
        val authority = if (pathStart >= 0) base.substring(authorityStart, pathStart) else base.substring(authorityStart)
        val path = if (pathStart >= 0) base.substring(pathStart) else ""

        val atIndex = authority.lastIndexOf('@')
        val hostPort = if (atIndex >= 0) authority.substring(atIndex + 1) else authority
        val rawHost = if (hostPort.startsWith('[')) {
            val closeBracket = hostPort.indexOf(']')
            if (closeBracket >= 0) hostPort.substring(0, closeBracket + 1) else hostPort
        } else {
            val colonIndex = hostPort.indexOf(':')
            if (colonIndex >= 0) hostPort.substring(0, colonIndex) else hostPort
        }
        val host = rawHost.lowercase(Locale.ROOT).removePrefix("www.")
        return host to path
    }

    private fun unwrapRedirect(host: String, path: String, query: String): String? {
        val targetParam = when {
            GOOGLE_HOST_REGEX.containsMatchIn(host) && path == "/url" ->
                getQueryParam(query, "q") ?: getQueryParam(query, "url")
            (host == "l.facebook.com" || host == "lm.facebook.com" || host == "m.facebook.com") && path == "/l.php" ->
                getQueryParam(query, "u")
            (host == "l.instagram.com" || host == "l.threads.net" || host == "l.threads.com") && (path.isEmpty() || path == "/") ->
                getQueryParam(query, "u")
            matchesDomain(host, "youtube.com") && path == "/redirect" ->
                getQueryParam(query, "q")
            host == "out.reddit.com" ->
                getQueryParam(query, "url")
            host.endsWith(".safelinks.protection.outlook.com") ->
                getQueryParam(query, "url")
            matchesDomain(host, "linkedin.com") && path == "/redir/redirect" ->
                getQueryParam(query, "url")
            host == "exit.sc" ->
                getQueryParam(query, "url")
            host == "away.vk.com" && path == "/away.php" ->
                getQueryParam(query, "to")
            host == "steamcommunity.com" && (path == "/linkfilter" || path == "/linkfilter/") ->
                getQueryParam(query, "u") ?: getQueryParam(query, "url")
            host == "t.umblr.com" && path == "/redirect" ->
                getQueryParam(query, "z")
            else -> null
        } ?: return null

        val decoded = runCatching { URLDecoder.decode(targetParam, "UTF-8") }.getOrNull() ?: return null
        return decoded.takeIf {
            it.startsWith("http://", ignoreCase = true) || it.startsWith("https://", ignoreCase = true)
        }
    }

    private fun getQueryParam(query: String, name: String): String? {
        var start = 0
        while (start < query.length) {
            val amp = query.indexOf('&', start)
            val end = if (amp >= 0) amp else query.length
            val eq = query.indexOf('=', start)
            if (eq in start until end) {
                val key = query.substring(start, eq).lowercase(Locale.ROOT)
                if (key == name) {
                    return query.substring(eq + 1, end)
                }
            }
            start = end + 1
        }
        return null
    }

    private fun cleanPath(host: String, base: String, path: String): String {
        if (path.isEmpty()) return base
        if (!AMAZON_HOST_REGEX.containsMatchIn(host) && !matchesDomain(host, "imdb.com")) return base
        val match = PATH_REF_REGEX.find(path) ?: return base
        return base.substring(0, base.length - match.value.length)
    }

    private fun cleanQuery(host: String, path: String, query: String): String {
        if (query.isEmpty()) return query
        val parts = query.split('&')
        var kept: MutableList<String>? = null

        for (i in parts.indices) {
            val part = parts[i]
            val eq = part.indexOf('=')
            val key = (if (eq >= 0) part.substring(0, eq) else part).lowercase(Locale.ROOT)
            val remove = key.isEmpty() || shouldRemoveParam(host, path, key)
            if (remove) {
                if (kept == null) {
                    kept = ArrayList(parts.size - 1)
                    for (j in 0 until i) kept.add(parts[j])
                }
            } else {
                kept?.add(part)
            }
        }

        return kept?.joinToString("&") ?: query
    }

    private fun cleanFragment(fragment: String): String {
        if (fragment.isEmpty() || fragment.startsWith("#/")) return fragment
        val lower = fragment.lowercase(Locale.ROOT)
        for (prefix in TRACKING_FRAGMENT_PREFIXES) {
            if (lower.startsWith(prefix)) return ""
        }
        return fragment
    }

    private fun shouldRemoveParam(host: String, path: String, key: String): Boolean {
        if (key in GLOBAL_TRACKING_PARAMS) return true
        for (prefix in GLOBAL_TRACKING_PREFIXES) {
            if (key.startsWith(prefix)) return true
        }
        return when {
            matchesDomain(host, "youtube.com") || host == "youtu.be" || matchesDomain(host, "youtube-nocookie.com") ->
                key in YOUTUBE_PARAMS
            matchesDomain(host, "twitter.com") || matchesDomain(host, "x.com") ||
                matchesDomain(host, "fxtwitter.com") || matchesDomain(host, "vxtwitter.com") ||
                matchesDomain(host, "fixupx.com") || matchesDomain(host, "nitter.net") ->
                key in TWITTER_PARAMS
            matchesDomain(host, "spotify.com") ->
                key in SPOTIFY_PARAMS
            matchesDomain(host, "instagram.com") || host == "instagr.am" ->
                shouldRemoveInstagramParam(path, key)
            matchesDomain(host, "threads.net") || matchesDomain(host, "threads.com") ->
                key in THREADS_PARAMS
            matchesDomain(host, "facebook.com") || matchesDomain(host, "fb.com") || host == "fb.watch" ->
                key in FACEBOOK_PARAMS
            matchesDomain(host, "reddit.com") || host == "redd.it" ->
                key in REDDIT_PARAMS
            matchesDomain(host, "tiktok.com") ->
                key in TIKTOK_PARAMS
            AMAZON_HOST_REGEX.containsMatchIn(host) || host == "amzn.to" || host == "amzn.eu" || host == "a.co" ->
                key in AMAZON_PARAMS
            EBAY_HOST_REGEX.containsMatchIn(host) ->
                key in EBAY_PARAMS
            ALIEXPRESS_HOST_REGEX.containsMatchIn(host) ->
                key in ALIEXPRESS_PARAMS
            matchesDomain(host, "linkedin.com") || host == "lnkd.in" ->
                key in LINKEDIN_PARAMS
            matchesDomain(host, "substack.com") ->
                key in SUBSTACK_PARAMS
            matchesDomain(host, "medium.com") ->
                key in MEDIUM_PARAMS
            GOOGLE_HOST_REGEX.matches(host) && (path == "/search" || path == "/" || path.isEmpty()) ->
                key in GOOGLE_SEARCH_PARAMS
            matchesDomain(host, "bing.com") ->
                key in BING_PARAMS
            matchesDomain(host, "wikipedia.org") ->
                key in WIKIPEDIA_PARAMS
            matchesDomain(host, "imdb.com") ->
                key in IMDB_PARAMS
            PINTEREST_HOST_REGEX.containsMatchIn(host) || host == "pin.it" ->
                key in PINTEREST_PARAMS
            matchesDomain(host, "soundcloud.com") ->
                key in SOUNDCLOUD_PARAMS
            host == "music.apple.com" || host == "podcasts.apple.com" ->
                key in APPLE_MEDIA_PARAMS
            matchesDomain(host, "etsy.com") ->
                key in ETSY_PARAMS
            else -> false
        }
    }

    private fun shouldRemoveInstagramParam(path: String, key: String): Boolean {
        if (key in INSTAGRAM_PARAMS || key.startsWith("__cft__")) return true
        return isInstagramContentOrProfilePath(path) && key !in INSTAGRAM_ALLOWED_PARAMS
    }

    private fun isInstagramContentOrProfilePath(path: String): Boolean {
        if (INSTAGRAM_CONTENT_PATH_REGEX.matches(path)) return true
        val profileMatch = INSTAGRAM_PROFILE_PATH_REGEX.matchEntire(path) ?: return false
        return profileMatch.groupValues[1].lowercase(Locale.ROOT) !in INSTAGRAM_RESERVED_PATHS
    }

    private fun matchesDomain(host: String, domain: String): Boolean =
        host == domain || host.endsWith(".$domain")

    private fun splitTrailingPunctuation(raw: String): Pair<String, String> {
        var end = raw.length
        while (end > 0) {
            val shouldTrim = when (raw[end - 1]) {
                '.', ',', ';', ':', '!', '?', '\'', '"', '>' -> true
                ')' -> {
                    val slice = raw.substring(0, end)
                    slice.count { it == ')' } > slice.count { it == '(' }
                }
                ']' -> {
                    val slice = raw.substring(0, end)
                    slice.count { it == ']' } > slice.count { it == '[' }
                }
                else -> false
            }
            if (shouldTrim) end-- else break
        }
        return raw.substring(0, end) to raw.substring(end)
    }
}
