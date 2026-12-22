# Typosquat & Phishing Domain Detector

A simple tool that checks a list of domains and tells you which ones look suspicious. It's designed for people who are not developers. You edit a few lines in one file, and run it.

## What it does, in plain terms

You give it a list of domains (for example, ones you've seen in emails, or ones you're worried about). It checks two things for each one:

1. **How new is it?** Domains used for phishing are usually registered days or weeks before they're used.
2. **How similar is it to a brand you care about?** Something like `paypa1.com` is designed to look like `paypal.com` at a quick glance. Your exact brand name on another ending (`paypal.net`) or inside a longer name (`paypal-support.com`) also counts as a lookalike.

If a domain is both new AND a close lookalike, it gets marked as high risk. Everything else is marked as fine. A full report is saved to a spreadsheet file so you can review it.

## What's in this folder

| File | What it's for |
|---|---|
| `typosquat_detector.py` | The tool itself. This is the only file you need to edit. |
| `requirements.txt` | A list of what needs to be installed (just one thing). |
| `README.md` | This file. |
| `sample_output.csv` | An example of what your results will look like. |

## Before you start

You'll need:

- A computer with Python installed (see Step 1 below if you're not sure)
- A free WhoisFreaks account (takes about 2 minutes, no credit card needed)

## Step-by-step setup

### Step 1: Check if Python is installed

Open your terminal (Mac/Linux: Terminal app. Windows: PowerShell, search for it in the Start menu) and type:

```
python --version
```

If you see something like `Python 3.10.2`, you're good, skip to Step 2.

If you get an error, download Python from [python.org/downloads](https://www.python.org/downloads/) and install it. On Windows, make sure you check the box that says "Add Python to PATH" during installation.

### Step 2: Get a free WhoisFreaks API key

1. Go to [whoisfreaks.com](https://whoisfreaks.com)
2. Sign up for a free account (no credit card required for the free tier)
3. Once logged in, find your API key in your account dashboard
4. Copy it, you'll need it in Step 4

### Step 3: Install the one thing this tool needs

In your terminal, navigate to this folder. For example, if you unzipped it to your Downloads folder:

**Windows:**
```
cd Downloads\typosquat-detector
```

**Mac/Linux:**
```
cd Downloads/typosquat-detector
```

Then run:

```
pip install -r requirements.txt
```

This installs `requests`, the only thing the script needs. You only have to do this once.

### Step 4: Fill in your settings

Open `typosquat_detector.py` in any text editor (Notepad, TextEdit, VS Code, whatever you have).

Near the top, you'll see a section that looks like this:

```python
API_KEY = "PASTE_YOUR_WHOISFREAKS_API_KEY_HERE"

DOMAINS_TO_CHECK = [
    "example-domain-1.com",
    "example-domain-2.com",
]

WATCHLIST = [
    "yourbrand.com",
]
```

Change it to your real information:

```python
API_KEY = "abc123yourrealkeyhere"

DOMAINS_TO_CHECK = [
    "suspicious-domain-you-saw.com",
    "another-one-to-check.net",
]

WATCHLIST = [
    "yourcompany.com",
    "paypal.com",
]
```

A few tips:

- Keep the quotation marks around each domain
- Keep the comma after each domain (except the last one, that's optional)
- `WATCHLIST` should include your own domain, plus any well-known brands you want to protect against being impersonated
- You can add as many domains as you want to either list, just follow the same pattern

There are also two settings below that you usually don't need to change:

```python
AGE_THRESHOLD_DAYS = 30       # domains younger than this = "new"
LOOKALIKE_THRESHOLD = 2       # how close a match counts as suspicious
```

Leave these as-is unless you have a specific reason to adjust them. Lower `LOOKALIKE_THRESHOLD` means stricter matching (fewer domains flagged), higher means looser (more domains flagged, including some false positives).

Save the file when you're done editing.

### Step 5: Run it

Back in your terminal (same folder as before):

```
python typosquat_detector.py
```

You'll see it check each domain one by one, live in the terminal.

### Step 6: Check your results

A file called `results.csv` will appear in the same folder. Open it in Excel, Google Sheets, or Numbers. Each row is a domain, with columns showing its age, how close it matched your watchlist, and whether it was flagged as high risk.

## What to do with a flagged domain

Getting flagged doesn't mean "block immediately." It means "worth a closer look." Some things worth checking manually:

- Does the registrant country match where the real company operates?
- Does the domain have an SSL certificate, and when was it issued?
- What do the DNS records look like?

## If something goes wrong

**"The 'requests' library is not installed"**
Run `pip install -r requirements.txt` again (Step 3).

**"You haven't added your API key yet" / "You haven't added any real domains"**
The script is telling you it's still using the example placeholder text. Go back to Step 4 and make sure you replaced both `API_KEY` and `DOMAINS_TO_CHECK` with your real information, then save the file.

**A domain shows an error in the results instead of a risk status**
This usually means either your API key ran out of free credits, or that specific domain couldn't be looked up (sometimes happens with very new or unusual domains). The `error` column in `results.csv` will tell you what went wrong.

**Nothing happens when I type `python typosquat_detector.py`**
Make sure you're in the right folder. Type `dir` (Windows) or `ls` (Mac/Linux) and confirm you can see `typosquat_detector.py` listed. If not, use `cd` to navigate to the folder where you unzipped this tool.

## A note on API usage

Each domain you check uses one API credit. WhoisFreaks gives you free credits to start, more than enough to test this out. If you're planning to check large batches of domains regularly, check their pricing page for higher-volume plans.
