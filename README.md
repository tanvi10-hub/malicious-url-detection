# 🛡️ Malicious URL Detector

[![Tests](https://github.com/tanvi10-hub/malicious-url-detection/actions/workflows/python-app.yml/badge.svg)](https://github.com/tanvi10-hub/malicious-url-detection/actions/workflows/python-app.yml)

A Flask web app that checks a link and labels it **benign**, **phishing**,
**malware** or **defacement**, using a Random Forest trained on 925,000 URLs, including phishing
links reported up to October 2026.

| Real site (not on any list) | Fake PayPal page |
|---|---|
| ![Zomato classified as benign](docs/screenshot-safe.png) | ![PayPal look-alike classified as phishing](docs/screenshot-phishing.png) |

## 👥 Team

- **Tanvi Gode**
- **Astha Singh**
- **Gayatri Tasalwar**

## 🚀 Quick start

Needs Python 3.11 or newer.

```bash
git clone https://github.com/tanvi10-hub/malicious-url-detection.git
cd malicious-url-detection
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python src/app.py
```

Open http://localhost:5000. On first start the app downloads the model
(20 MB) from the repo's [`model-files` branch](https://github.com/tanvi10-hub/malicious-url-detection/tree/model-files).

Command-line version:

```bash
python src/app_cli.py https://www.zomato.com http://paypal.com.secure-login.xyz/verify
```

Docker: `docker compose up --build`. Render: the repo includes `render.yaml`
(see [DEPLOYMENT.md](DEPLOYMENT.md)).

## 🛠️ How it works

1. **Clean the address.** `http://`, `https://` and `www.` are removed and the
   host is lower-cased, so `https://www.Example.com/` and `example.com` look the same
   to the model (see "What was fixed" for why this matters).
2. **Trusted-sites check.** If the link's *full* registered domain is on a short
   list (`google.com`, `paypal.com`, `sbi.co.in`, ...), it is marked safe.
   `mail.google.com` matches; `google.tk`, `google.com.evil.xyz` and `paypal-login.com` do not.
   Parts of trusted sites where anyone can publish (Google Sites, Docs, Forms,
   OneDrive, ...) are not trusted, because phishing kits use them.
3. **41 features** are measured on the cleaned address
   ([`src/utils.py`](src/utils.py)): length, counts of dots, hyphens, digits and
   symbols, entropy, IP-address host, port number, subdomain depth, a risky
   top-level domain (`.tk`, `.xyz`, ...), a downloadable program at the end
   (`.exe`, `.apk`, `.sh`, ...), words like "login" or "verify", and signs common
   in today's phishing: a **free website builder** (`web.app`, `framer.app`,
   `webflow.io`, ...), a **link shortener** (`qrco.de`, `bit.ly`, ...), and a
   **brand name in the wrong place** (`paypal` in `paypal.com.secure-login.xyz`,
   `microsoft` in `microsoft-365-login.framer.app`).
4. **Random Forest** (60 trees, depth 16) gives a probability for each of the
   four classes. The page shows the result, the probabilities and the key features.

```
src/
  app.py          Flask app (/ , /analyze , /health)
  app_cli.py      command-line version
  predictor.py    loads the model and classifies one URL (used by both)
  utils.py        URL cleaning and the 41 features
  train_model.py  trains the model and writes results/metrics.json
templates/, static/   web page
tests/            51 automated tests (run in GitHub Actions)
notebooks/        first exploration (see the note at the top of each)
```

## 📊 Results

Three honest tests, on websites the model never saw during training:

**1. Newest phishing (3,006 links).** PhishTank phishing links reported from
1 November to 4 December 2026. The model was trained only on links reported
before November, and none of these websites were in its training data.

**2. Real-world set (48,812 URLs, 2026).** 24,406 popular websites from
Tranco plus 24,406 live malicious links from URLhaus and OpenPhish
([Kaggle](https://www.kaggle.com/datasets/dhrubangtalukdar/real-world-phishing-url-classification-data)).
These websites were removed from the training data.

| | First model (v1) | Fixed model (v3) | **Current (v4)** |
|---|---|---|---|
| Newest phishing caught (test 1) | – | 78.1% | **87.6%** |
| Accuracy, safe vs. unsafe (test 2) | 50.1% | 95.1% | **96.8%** |
| Malicious links caught (test 2) | 99.1% | 98.0% | **99.2%** |
| Phishing pages caught, OpenPhish (test 2) | 88.7% | 66.7% | **84.3%** |
| Real sites wrongly flagged (test 2) | 98.8% | 7.7% | **5.6%** |

v1 "caught" almost everything only because it flagged almost every link, real
sites included. v4 added newer phishing data (see "Phishing update" below).

**3. Mixed test split (191,114 URLs).** 20% of the training sources, split *by
website*, so all pages of one site are either in training or in the test.

| | Precision | Recall |
|---|---|---|
| Benign | 0.88 | 0.76 |
| Defacement | 0.61 | 0.90 |
| Malware | 0.96 | 0.83 |
| Phishing | 0.55 | 0.67 |
| **Accuracy (4 classes)** | | **75.6%** |
| Safe vs. unsafe accuracy | | 77.2% |

This test is harder and noisier: the Kaggle labels contain mistakes (for
example, `tools.ietf.org/html/rfc893` is labelled phishing), and older PhiUSIIL
phishing pages look like ordinary home pages. Full numbers:
[`results/metrics.json`](results/metrics.json).

## 🎣 Phishing update (v4, December 2026)

v3 missed one in three live phishing pages. Today's phishing mostly lives on
free website builders, link shorteners and pages anyone can publish on big sites,
which the 2019-era Kaggle data barely contains. So:

- **Newer data:** 31,000 verified PhishTank phishing links (reported up to
  October 2026) and the PhiUSIIL dataset (2024: 121,000 real sites, 69,000 phishing links).
- **10 new features:** free hosting, link shortener, brand name outside the real
  domain, brand plus extra words (`paypal-secure-login.com`), and the shape of
  the host and path (number of words, longest word, share of digits and vowels, `.php`/`.html` pages).
- **Trusted list:** Google Sites, Docs, Forms, OneDrive and similar pages are no
  longer trusted (15 of the newest phishing links were on `sites.google.com`).
- **Fair testing:** links reported in November–December 2026 are kept for testing
  only, and every test website is removed from training.

## 🔧 What was fixed (December 2026)

The first version reported **96.9% accuracy** in the notebook, but in use it
called almost every real website phishing (`stackoverflow.com` 94%,
`flipkart.com` 95%, `sbi.co.in` 86%; in the notebook even `google.com` 98%).

- **Shortcut learning.** In the Kaggle data only 8% of benign URLs start with
  `http`, but 100% of defacement and 96% of malware URLs do. The model's most
  important feature was "starts with http", so it learned how the dataset writes
  URLs, not what makes them dangerous; and the app added `https://` to every
  input. Fix: the scheme and `www.` are removed before any feature is measured.
- **No plain home pages among benign examples.** About 76,000 popular sites from the
  Tranco top 100,000 were added as benign examples (sites in the real-world test set were left out).
- **Leaky test.** The 96.9% came from a random split where pages of the same site
  were in both training and test. The test is now split by website.
- **Unsafe trusted list.** It compared only the name, so `google.tk/login`
  was "100% safe". It now compares the full domain.
- **False claims removed** from the page and README ("99%+ accuracy",
  "XGBoost backup", "domain age", "works in-browser").
- **CI fixed.** Python 3.9/3.10 could not install the pinned packages; one
  workflow now runs on 3.11 and 3.12 with real tests.
- Removed a second CLI script that only worked on one Windows PC, fixed
  `docker-compose.yml`, stopped logging the URLs users check, and the domain
  list no longer has to be downloaded when the app starts.

## ⚠️ Limitations

- It looks only at the text of the link. It does not open the page, check
  domain age, or look the link up in a blocklist, so a clean-looking new
  phishing address can pass (about 1 in 8 of the newest phishing links), and
  about 1 in 18 real sites gets flagged (for example `bbc.co.uk/news`).
- Personal pages on free hosting (for example a `github.io` portfolio) are
  often flagged, because most new phishing uses the same hosts.
- Phishing tricks change every month; the model needs retraining with fresh
  PhishTank data to keep up.
- Use it as a learning project and a second opinion, not as your only protection.

## 🔬 Train the model

Download into `data/`:

| File | Source |
|---|---|
| `malicious_phish.csv` | [Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (651,191 URLs) |
| `tranco.csv` | [Tranco top 1M](https://www.kaggle.com/datasets/kushagrasharma021/tranco) (CC0) |
| `PhiUSIIL_Phishing_URL_Dataset.csv` | `raw/` folder of [PhiUSIIL](https://www.kaggle.com/datasets/lamhuy8904/phiusiil-phishing-url-dataset) (CC BY 4.0; Prasad and Chandra, *Computers & Security*, 2024) |
| `phishtank_verified_online.csv` | `verified_online.csv` from [url_phishtank](https://www.kaggle.com/datasets/nguyenquocvuongvn/url-phishtank) (MIT; PhishTank, up to 4 Dec 2026) |
| `real_world.csv` (optional test set) | `phishing_url_dataset_unique.csv` from [Real-World Phishing URL data](https://www.kaggle.com/datasets/dhrubangtalukdar/real-world-phishing-url-classification-data) (MIT) |

```bash
python src/train_model.py
```

It takes about three minutes and writes `models/rf_model_v4.pkl`,
`models/label_encoder_v4.pkl` and `results/metrics.json`. Missing optional
files are skipped. With a newer PhishTank file, move the test date with
`--phishtank-cutoff YYYY-MM-DD`.

Run the tests with `pip install pytest && pytest`.

## 💻 Technology

Python, Flask, scikit-learn (Random Forest), pandas, tldextract, HTML/CSS/JavaScript,
pytest, GitHub Actions, Docker, Render.

## 📜 License

MIT, see [LICENSE](LICENSE).
