// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.latin

import helium314.keyboard.latin.utils.LinkSanitizer
import kotlin.test.Test
import kotlin.test.assertEquals

class LinkSanitizerTest {

    @Test fun `plain text without urls is unchanged`() {
        val text = "Hello world! ?utm_source=not-a-link foo=bar"
        assertEquals(text, LinkSanitizer.sanitize(text))
    }

    @Test fun `clean url is unchanged`() {
        val url = "https://example.com/articles/hello-world?page=2&sort=asc#comments"
        assertEquals(url, LinkSanitizer.sanitize(url))
    }

    @Test fun `strips global tracking parameters and preserves functional ones`() {
        val input = "https://example.com/post?utm_source=newsletter&id=42&utm_medium=email&fbclid=IwAR123&gclid=abc&lang=en"
        assertEquals("https://example.com/post?id=42&lang=en", LinkSanitizer.sanitize(input))
    }

    @Test fun `drops question mark when all parameters are removed`() {
        val input = "https://example.com/post?utm_source=twitter&mc_cid=abc&mc_eid=def"
        assertEquals("https://example.com/post", LinkSanitizer.sanitize(input))
    }

    @Test fun `sanitizes youtube links while preserving video and timestamp`() {
        assertEquals(
            "https://youtu.be/dQw4w9WgXcQ?t=42",
            LinkSanitizer.sanitize("https://youtu.be/dQw4w9WgXcQ?si=secret123&t=42"),
        )
        assertEquals(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            LinkSanitizer.sanitize("https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=secret&feature=youtu.be&pp=ygU"),
        )
    }

    @Test fun `sanitizes twitter and x links without affecting other domains s and t params`() {
        assertEquals(
            "https://x.com/user/status/1234567890",
            LinkSanitizer.sanitize("https://x.com/user/status/1234567890?s=20&t=abcdef"),
        )
        val nonTwitter = "https://example.org/search?s=kotlin&t=123"
        assertEquals(nonTwitter, LinkSanitizer.sanitize(nonTwitter))
    }

    @Test fun `sanitizes spotify instagram reddit and tiktok links`() {
        assertEquals(
            "https://open.spotify.com/track/4uLU6hMCjMI75M1A2tKUQC",
            LinkSanitizer.sanitize("https://open.spotify.com/track/4uLU6hMCjMI75M1A2tKUQC?si=abc123&nd=1"),
        )
        assertEquals(
            "https://www.instagram.com/p/C123456/?img_index=2",
            LinkSanitizer.sanitize("https://www.instagram.com/p/C123456/?igsh=abc&img_index=2"),
        )
        assertEquals(
            "https://www.reddit.com/r/android/comments/abc/title/?context=3",
            LinkSanitizer.sanitize("https://www.reddit.com/r/android/comments/abc/title/?share_id=xyz&utm_source=share&context=3"),
        )
        assertEquals(
            "https://www.tiktok.com/@user/video/123456",
            LinkSanitizer.sanitize("https://www.tiktok.com/@user/video/123456?_t=abc&_r=1&is_from_webapp=1&sender_device=pc"),
        )
    }

    @Test fun `sanitizes amazon path ref and tracking params while preserving variant params`() {
        assertEquals(
            "https://www.amazon.com/dp/B08N5WRWNW?th=1",
            LinkSanitizer.sanitize("https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?qid=123&sr=8-1&tag=aff-20&th=1&pd_rd_r=xyz"),
        )
        assertEquals(
            "https://www.amazon.co.uk/gp/product/B08N5WRWNW?psc=1",
            LinkSanitizer.sanitize("https://www.amazon.co.uk/gp/product/B08N5WRWNW/ref=ppx_yo_dt_b_asin_title_o00_s00?ie=UTF8&psc=1&tag=uk-21"),
        )
    }

    @Test fun `does not strip github ref param`() {
        val url = "https://github.com/HeliBorg/HeliBoard/blob/main/README.md?ref=main"
        assertEquals(url, LinkSanitizer.sanitize(url))
    }

    @Test fun `does not strip medium friend link sk param`() {
        val url = "https://medium.com/@author/article-123?sk=secretfriendtoken"
        assertEquals(url, LinkSanitizer.sanitize(url))
        assertEquals(
            "https://medium.com/@author/article-123?sk=secretfriendtoken",
            LinkSanitizer.sanitize("https://medium.com/@author/article-123?source=rss&sk=secretfriendtoken"),
        )
    }

    @Test fun `sanitizes google search tracking params while preserving query`() {
        val input = "https://www.google.com/search?q=heliboard&oq=heli&gs_lcrp=xyz&ved=123&ei=456&rlz=1C1&sourceid=chrome&ie=UTF-8"
        assertEquals(
            "https://www.google.com/search?q=heliboard&ie=UTF-8",
            LinkSanitizer.sanitize(input),
        )
    }

    @Test fun `unwraps redirect wrappers and sanitizes destination`() {
        assertEquals(
            "https://example.com/article?id=9",
            LinkSanitizer.sanitize("https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Farticle%3Fid%3D9%26utm_source%3Ddocs&sa=D&ust=123"),
        )
        assertEquals(
            "https://example.com/page",
            LinkSanitizer.sanitize("https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2Fpage%3Ffbclid%3Dabc&h=AT0"),
        )
        assertEquals(
            "https://example.com/safe",
            LinkSanitizer.sanitize("https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2Fsafe%3Futm_campaign%3Dmail&data=05"),
        )
    }

    @Test fun `handles multiple urls punctuation and balanced parentheses`() {
        val input = "Look at (https://en.wikipedia.org/wiki/Foo_(bar)?wprov=sfla1) and https://example.com?utm_source=1!"
        assertEquals(
            "Look at (https://en.wikipedia.org/wiki/Foo_(bar)) and https://example.com!",
            LinkSanitizer.sanitize(input),
        )
    }

    @Test fun `handles www urls without scheme and keeps fragment anchors`() {
        assertEquals(
            "www.example.com/page#section-2",
            LinkSanitizer.sanitize("www.example.com/page?utm_source=x#section-2"),
        )
        assertEquals(
            "https://example.com/page",
            LinkSanitizer.sanitize("https://example.com/page#utm_source=social"),
        )
    }

    @Test fun `sanitizes imdb path refs and query refs`() {
        assertEquals(
            "https://www.imdb.com/title/tt0111161",
            LinkSanitizer.sanitize("https://www.imdb.com/title/tt0111161/ref=nv_sr_srsg_0"),
        )
        assertEquals(
            "https://www.imdb.com/title/tt0111161/",
            LinkSanitizer.sanitize("https://www.imdb.com/title/tt0111161/?ref_=nv_sr_srsg_0"),
        )
    }

    @Test fun `does not strip google search params on non-search subdomains`() {
        val url = "https://docs.google.com/?sa=test&usg=abc"
        assertEquals(url, LinkSanitizer.sanitize(url))
    }

    @Test fun `unwraps nested redirect wrappers`() {
        val inner = "https%3A%2F%2Fexample.com%2Ftarget%3Fid%3D7%26utm_source%3Dfb"
        val middle = "https%3A%2F%2Fl.facebook.com%2Fl.php%3Fu%3D${java.net.URLEncoder.encode(inner, "UTF-8")}"
        assertEquals(
            "https://example.com/target?id=7",
            LinkSanitizer.sanitize("https://www.google.com/url?q=$middle&sa=D"),
        )
    }

    @Test fun `strips rotating and unknown tracking params on instagram content and profile links`() {
        assertEquals(
            "https://www.instagram.com/reel/DTx12345/",
            LinkSanitizer.sanitize("https://www.instagram.com/reel/DTx12345/?stkn=abc123&vrfl=xyz789"),
        )
        assertEquals(
            "https://www.instagram.com/p/C123456/?img_index=2",
            LinkSanitizer.sanitize("https://www.instagram.com/p/C123456/?psln=abc&abcd=efgh&img_index=2"),
        )
        assertEquals(
            "https://www.instagram.com/some.user/",
            LinkSanitizer.sanitize("https://www.instagram.com/some.user/?srtk=abc&__cft__[0]=def&__tn__=R"),
        )
        assertEquals(
            "https://www.instagram.com/someuser/reel/DTx12345/",
            LinkSanitizer.sanitize("https://www.instagram.com/someuser/reel/DTx12345/?exln=123&dlrf=456"),
        )
        assertEquals(
            "https://www.instagram.com/stories/someuser/1234567890/",
            LinkSanitizer.sanitize("https://www.instagram.com/stories/someuser/1234567890/?r=1&igsh=abc"),
        )
        assertEquals(
            "https://www.instagram.com/share/reel/BAc123/",
            LinkSanitizer.sanitize("https://www.instagram.com/share/reel/BAc123/?stkn=xyz"),
        )
        assertEquals(
            "https://www.instagram.com/accounts/login/?next=%2Fp%2FC123%2F",
            LinkSanitizer.sanitize("https://www.instagram.com/accounts/login/?next=%2Fp%2FC123%2F&stkn=abc"),
        )
    }
}
