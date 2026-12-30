# MintCrawl 🌱

[![M8ven Score](https://m8ven.ai/badge/mcp/moinul-dev-mintcrawl-q9yf7g?v=e650cca10be11413989478f3031c82c6)](https://m8ven.ai/mcp/moinul-dev-mintcrawl-q9yf7g?s=readme)

**Any website. Clean data.**

MintCrawl turns public web pages into clean Markdown your app or AI can use.
Live at **https://mintcrawl.moinulstudio.xyz** — playground, REST API and a remote
MCP server for Claude, ChatGPT, Cursor and any MCP client.

**Portfolio:** https://moinulstudio.xyz · **More tools:** [TrioForge AI](https://trioforge.moinulstudio.xyz) — 3-agent AI SEO team (free audit), also an [Agensi agent skill](https://www.agensi.io/creators/moinul).

**Agent skill:** [MintCrawl Pro Toolkit on Agensi ($12)](https://www.agensi.io/skills/mintcrawl-pro-toolkit) — batch scraping, extraction schemas and delivery templates for AI agents. Free starter: [MintCrawl Scrape Starter](https://www.agensi.io/skills/mintcrawl-scrape-starter).

## Tools

| Tool | Endpoint | What it does |
|---|---|---|
| Scrape | `POST /api/scrape` | One page → clean Markdown, metadata, links |
| Search | `POST /api/search` | Web search → titles, URLs, snippets (Exa/Tavily key required) |
| Map | `POST /api/map` | Discover site URLs from sitemap + homepage (robots respected) |
| Crawl | `POST /api/crawl` | Breadth-first crawl, Markdown per page (robots respected) |
| Email | `POST /api/email` | Publicly listed emails on one page |
| Extract | `POST /api/extract` | Structured JSON: headings, images, socials, emails, phones |
| Batch | `POST /api/batch` | Scrape many URLs in one call |
| MCP | `POST /mcp` | All seven as MCP tools (Streamable HTTP, stateless) |

Anonymous use works with small limits. A free account gets 500 credits/month,
API keys and a dashboard. Starter ($9 / ৳999) = 5,000 credits, Pro
($29 / ৳2,999) = 25,000. Credit costs: scrape/extract/email 1, map 2,
search 5, batch 1/URL, crawl 1/page.

## Quick start

```bash
curl -X POST https://mintcrawl.moinulstudio.xyz/api/scrape \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer mc_live_YOUR_KEY" \
  -d '{"url": "https://en.wikipedia.org/wiki/Web_scraping"}'
```

```bash
# MCP for Claude Code
claude mcp add --transport http mintcrawl https://mintcrawl.moinulstudio.xyz/mcp \
  --header "Authorization: Bearer mc_live_YOUR_KEY"
```

Full reference: https://mintcrawl.moinulstudio.xyz/docs.html

## Honest limits

- Server-rendered HTML only — no JavaScript rendering, no login/paywall
  bypass, no proxy rotation, no anti-bot fighting.
- Only public http/https URLs on standard ports; private/metadata addresses
  are blocked (SSRF guard, incl. DNS resolution check and redirect
  re-validation). 2 MB response cap, timeouts, per-IP rate limit.
- Map/crawl honour robots.txt. Email extraction is single-page,
  public-listings only. PDF parsing is "coming soon", not faked.

## Stack

Static pages + one Cloudflare Pages `_worker.js` (API, MCP, accounts,
credits, manual payments) + Workers KV. No paid services. Search is wired to
an `EXA_API_KEY` (fallback `TAVILY_API_KEY`) secret; without a key the search
endpoint honestly reports that it is being activated.

## Run your own

1. Copy `config.example.js` to `config.js` with your payment details
   (`config.js` is gitignored).
2. Create a Pages project + KV namespace, bind KV as `MC_KV`, set secrets
   `ADMIN_KEY` and optionally `EXA_API_KEY`.
3. Deploy the folder with `_worker.js` attached (see the owner's
   `deploy-mintcrawl.py` pattern: direct upload via the Cloudflare API).

## License

Source-available for learning. The MintCrawl name, branding and hosted
service belong to Moinul Islam. Only scrape content you have the right to use.
