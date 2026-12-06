"""
collectors/news_collector.py
Collects cybersecurity news from RSS feeds for the threat intelligence feed
"""

import feedparser
from datetime import datetime

FEEDS = [
    {"name": "Krebs on Security",   "url": "https://krebsonsecurity.com/feed/"},
    {"name": "The Hacker News",     "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "BleepingComputer",    "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "SecurityWeek",        "url": "https://feeds.feedburner.com/securityweek"},
    {"name": "SANS Internet Storm", "url": "https://isc.sans.edu/rssfeed_full.xml"},
]

def collect_news_feed(feed_info: dict, limit: int = 10):
    """Parse a single RSS feed and return formatted articles."""
    articles = []
    try:
        feed = feedparser.parse(feed_info["url"])
        for entry in feed.entries[:limit]:
            published = entry.get("published", datetime.utcnow().isoformat())
            # Normalize date
            try:
                import email.utils
                parsed_date = email.utils.parsedate_to_datetime(published).isoformat()
            except:
                parsed_date = datetime.utcnow().isoformat()

            articles.append({
                "title":     entry.get("title", "No title"),
                "url":       entry.get("link", ""),
                "summary":   entry.get("summary", "")[:400],
                "source":    feed_info["name"],
                "published": parsed_date,
            })
        print(f"[News] {feed_info['name']}: {len(articles)} articles")
    except Exception as e:
        print(f"[News] {feed_info['name']} error: {e}")
    return articles

def collect_all_news(limit_per_feed: int = 8):
    """Collect news from all configured RSS feeds."""
    all_articles = []
    for feed in FEEDS:
        all_articles += collect_news_feed(feed, limit_per_feed)

    # Sort by published date (newest first)
    all_articles.sort(key=lambda x: x.get("published", ""), reverse=True)
    print(f"[News Collector] Total articles: {len(all_articles)}")
    return all_articles

if __name__ == "__main__":
    articles = collect_all_news()
    for a in articles[:5]:
        print(f"[{a['source']}] {a['title']}")
