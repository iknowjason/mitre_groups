import logging
import sys
from datetime import datetime
from llama_index.core import SummaryIndex
from llama_index.core import Document
from llama_index.core import Settings
from llama_index.llms.openai_like import OpenAILike
from bs4 import BeautifulSoup
import feedparser
import requests

# Pin the LLM to an allowed model. LlamaIndex's default LLM is gpt-3.5-turbo,
# which is deprecated and returns HTTP 404 on the SANS LiteLLM proxy. The API key
# and base URL still come from the environment (OPENAI_API_KEY / OPENAI_API_BASE);
# only the model needs to change.
#
# We use OpenAILike rather than the OpenAI class: OpenAI() validates the model
# name against a table hardcoded in the llama-index-llms-openai package and
# raises "ValueError: Unknown model" for any model newer than the installed
# package. OpenAILike skips that table, so it works with whatever model names
# the proxy serves. It needs the context window stated explicitly.
MODEL = "gpt-6.2-sol"
Settings.llm = OpenAILike(model=MODEL, is_chat_model=True, context_window=400000)

# Configure logging
logging.basicConfig(stream=sys.stdout, level=logging.INFO)
logging.getLogger().addHandler(logging.StreamHandler(stream=sys.stdout))


def fetch_url(url):
    """Fetch url past Akamai's bot gate.

    CISA sits behind the Akamai CDN, which fingerprints the whole TLS/HTTP2
    stack -- not just the User-Agent -- so plain requests with a spoofed UA
    still gets an HTTP 403. curl_cffi impersonating Chrome sends a real
    browser's TLS/HTTP2 fingerprint and headers together, which clears the
    gate. Do NOT add manual browser headers with curl_cffi -- the preset
    supplies them. Fall back to plain requests if curl_cffi isn't installed.
    """
    try:
        from curl_cffi import requests as curl_requests
        return curl_requests.get(url, impersonate="chrome", timeout=30)
    except ImportError:
        print("[!] curl_cffi not installed; falling back to plain requests (may 403).")
        print("[!] To enable the CDN-resistant fetch: pip install curl_cffi")
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/126.0.0.0 Safari/537.36"
            )
        }
        return requests.get(url, headers=headers)


def llm_summarize(url):
    """
    Fetches the advisory from the given URL, generates a summary using LlamaIndex,
    and writes the summary to a text file named after the advisory ID.
    :param url: The URL of the cybersecurity advisory.
    """
    try:
        print(f"[+] Processing URL: {url}")

        # Extract the advisory ID from the URL
        advisory_id = url.split('/')[-1]
        file_name = f"{advisory_id}.txt"

        # Load webpage content (curl_cffi impersonates Chrome to get past Akamai)
        response = fetch_url(url)

        # Graceful handling if the CISA CDN (Akamai) gates this advisory request.
        # Skip this one advisory (no file written) rather than raising, so the
        # loop can continue with the remaining feed entries.
        if response.status_code != 200:
            print(f"[!] Skipping {url} -- HTTP {response.status_code} "
                  f"(CISA/Akamai gated this request; expected 200 OK). No file written.")
            return

        soup = BeautifulSoup(response.text, "html.parser")
        page_text = soup.get_text(separator="\n", strip=True)
        documents = [Document(text=page_text)]

        # Generate summary using LlamaIndex
        index = SummaryIndex.from_documents(documents)
        query_engine = index.as_query_engine()

        text_summary = query_engine.query(
            'Output this summary as text. Include all fields in the security advisory webpage. '
            'Include the URL that was fetched as the first field at the top of the text. '
            'Include the IOCs as a field if you can parse them from the section that shows IOCs.'
        )

        # Convert response to string
        summary = str(text_summary)

        # Write summary to file
        with open(file_name, "w") as file:
            file.write(summary)

        print(f"[+] Successfully written summary to {file_name}")

    except Exception as e:
        print(f"[!] Error processing {url}: {str(e)}")

cisa_all_alerts = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
# Fetch the RSS feed (curl_cffi impersonates Chrome to get past Akamai)
response = fetch_url(cisa_all_alerts)

# Graceful handling if Akamai gates the RSS feed request. Without the feed
# there are no advisories to summarize, so exit cleanly with a clear message.
if response.status_code != 200:
    print(f"[!] Expected HTTP 200 but received {response.status_code} for the RSS feed.")
    print("[!] The CISA site is behind the Akamai CDN and may be blocking automated")
    print("    requests (typically HTTP 403). No feed data to summarize. Exiting.")
    sys.exit(1)

feed = feedparser.parse(response.text)

for entry in feed.entries:
    print("Entry Title:", entry.title)
    print("Entry Link:", entry.link)
    # Call the summarize function
    llm_summarize(entry.link)
    print("Entry Published Date:", entry.published)
    # Skip summary for now
    #print("Entry Summary:", entry.summary)
    print("\n")

sys.exit()

# Below code is if you want to filter on a specific time range
# Get right now
now = datetime.now().astimezone()
time_range = timedelta(days=1)

for entry in feed.entries:
    date_parts = entry.published.split(" ")

    if len(date_parts[3]) == 2:
        year = "20" + date_parts[3]
        date_parts[3] = year
        fixed_date = " ".join(date_parts)
    else:
        fixed_date = entry.published

    entry_date = datetime.strptime(fixed_date, "%a, %d %b %Y %H:%M:%S %z")

    if now - entry_date <= time_range:
        print("Entry Title:", entry.title)
        print("Entry Link:", entry.link)
        print("Entry Published Date:", entry.published)
        print("Entry Summary:", entry.summary)
        print("\n")
