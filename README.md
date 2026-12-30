# DarkSword site checker

Checks whether a website shows signs of the DarkSword and Coruna attacks, which plant code on ordinary websites to break into iPhones that have not been updated. In December 2026 this [happened to Grazia Australia](https://www.abc.net.au/news/2026-12-30/iphone-users-on-grazia-website-exposed-to-cyber-attack/107542716).

**[Try it in your browser](https://skruzny.com/website-threat-check)**, with nothing to install.

It is for website owners and the people who look after their sites. It needs Python 3.9 or later and nothing else.

> **A clean result does not prove that a site is safe.** This tool finds known attacks and some common tricks. Attackers change addresses, and can show the code only to some visitors.

## Quick start

```sh
git clone https://github.com/Rony-opps/darksword-site-checker.git
cd darksword-site-checker
python3 -m darksword_site_checker update
python3 -m darksword_site_checker scan example.com.au
```

## What it does

**`scan`** reads up to five pages of a site as an iPhone would receive them, and the scripts they load. It looks for:

| Check | Result |
|---|---|
| Addresses on published attacker lists, including lightly disguised ones | Match |
| Scripts identical to known attack files | Match |
| Text that is specific to the attack kits | Match |
| Frames that are hidden off-screen, tiny or transparent | Review |
| Domains that imitate well-known services, such as a fake Google Fonts | Review |
| Outside code that iPhones get and desktop browsers do not | Review |

A **match** needs urgent attention. A **review** can have an innocent cause, such as an advertising script, so have someone look before you act.

```sh
python3 -m darksword_site_checker scan --file sites.txt     # one site per line
python3 -m darksword_site_checker scan example.com --pages 20
python3 -m darksword_site_checker scan example.com --urlscan      # also search past public scans
python3 -m darksword_site_checker scan example.com --domain-age   # flag newly registered outside domains
python3 -m darksword_site_checker scan example.com --json
```

The exit code is 0 for nothing found, 1 for review, 2 for a match and 3 if a site could not be checked, so you can run it on a schedule.

**`hunt`** lists sites that the public [urlscan.io](https://urlscan.io) archive saw contacting an attacker domain:

```sh
python3 -m darksword_site_checker hunt attacker-domain.example --days 30
```

**`update`** downloads the latest attacker lists. Run it before you scan.

urlscan.io limits searches without an account. For more, put a key from a free account in the `URLSCAN_API_KEY` environment variable.

## Safety

- It never runs code from a site. It only reads text.
- It never contacts an address on the attacker lists, even through a redirect.
- It prints addresses in a broken form, such as `bad[.]example`, so that nobody opens one by accident.
- It refuses private network addresses unless you pass `--allow-private`.
- It identifies itself as an iPhone browser, because the attack code may be shown only to iPhones. Site owners will see these visits in their logs.

## What it can miss

- New attacker addresses that are not on the lists yet, if the code uses no known trick.
- Code that is heavily disguised, or that appears only after a page runs in a browser.
- Code shown only in some countries, at some times or to some visitors.
- Pages it did not read. Each report lists what could not be checked.

## If you get a match

1. Do not open the reported address.
2. Save a copy of the page, the affected files and your server logs.
3. Find what added the code: a changed file, a content block, a plugin, or a third-party script.
4. Remove it, then change the passwords and keys that could have allowed it.
5. Tell your visitors to update their iPhones.

If the site is not yours, tell the owner privately before you post about it. In Australia you can [report to the ACSC](https://www.cyber.gov.au/about-us/about-asd-acsc/contact-us).

Get the owner's permission before you scan a site in depth.

## Put it on a website

`darksword_site_checker/web.py` is a small web service with a page where a visitor types an address and gets the result. It needs nothing beyond Python, on Linux or macOS.

```sh
python3 -m darksword_site_checker.web      # then open http://localhost:8080
sh deploy.sh YOUR-PROJECT-ID               # or put it on Google Cloud Run
```

It is built to be open to strangers:

- It connects only to public internet addresses. The address it checked is the one it connects to, so a changing DNS answer or a redirect cannot lead it inside your network.
- Each scan runs in its own process, which is stopped if it uses too much time or memory.
- It allows 5 scans an hour per visitor, 100 a day in total and 3 at once. A repeat check within 10 minutes gets the saved answer. The counts are in memory, so run one instance. They reset if it restarts.
- It does not log which sites people check. Your hosting service may log visitors' IP addresses.
- For a bot check, set `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET` from a free Cloudflare Turnstile account.
- `CONTACT_URL` sets where the "Book a free call" button goes. Set your own, because it goes to the author's booking page by default.

## Credits

Attacker lists come from the [iOS Exploit Delivery Tracker](https://github.com/netsec-it/ios-exploit-delivery-tracker) by its contributors, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Other indicators come from published work by [Google](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain), [iVerify](https://www.iverify.com/blog/ios-exploit-kits-global-news-sites), [Report URI](https://blog.report-uri.com/one-hijacked-analytics-script-and-russian-iphone-exploits-on-thousands-of-websites/), [Ransomnews](https://ransomnews.com/iphone-exploit-kit-vijay-sales-racetopprint-2026/) and [Sulat](https://news.sulat.com/2026/12/28/grazia-iphone-exploit/).

Built by Ron Skruzny with Claude. The code is under the [MIT License](LICENSE), except the tracker's data files, which keep their own licence.

## Tests

```sh
python3 -m unittest discover tests
```
