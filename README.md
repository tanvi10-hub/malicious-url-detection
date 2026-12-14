# 🛡️ Malicious URL Detector

[![Tests](https://github.com/tanvi10-hub/malicious-url-detection/actions/workflows/python-app.yml/badge.svg)](https://github.com/tanvi10-hub/malicious-url-detection/actions/workflows/python-app.yml)

A Flask web app that checks a link and labels it **benign**, **phishing**,
**malware** or **defacement**, using a Random Forest trained on 711,000 URLs.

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
(18 MB) from the repo's [`model-files` branch](https://github.com/tanvi10-hub/malicious-url-detection/tree/model-files).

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
3. **31 features** are measured on the cleaned address
   ([`src/utils.py`](src/utils.py)): length, counts of dots, hyphens, digits and
   symbols, entropy, IP-address host, port number, subdomain depth, a risky
   top-level domain (`.tk`, `.xyz`, ...), a downloadable program at the end
   (`.exe`, `.apk`, `.sh`, ...), words like "login" or "verify", and more.
4. **Random Forest** (60 trees, depth 16) gives a probability for each of the
   four classes. The page shows the result, the probabilities and the key features.

```
src/
  app.py          Flask app (/ , /analyze , /health)
  app_cli.py      command-line version
  predictor.py    loads the model and classifies one URL (used by both)
  utils.py        URL cleaning and the 31 features
  train_model.py  trains the model and writes results/metrics.json
templates/, static/   web page
tests/            44 automated tests (run in GitHub Actions)
notebooks/        first exploration (see the note at the top of each)
```

## 📊 Results

Two honest tests, on websites the model never saw during training:

**1. Kaggle test split (149,017 URLs).** The data was split *by website*, so all
pages of one site are either in training or in the test, never both.

| | Precision | Recall |
|---|---|---|
| Benign | 0.92 | 0.65 |
| Defacement | 0.70 | 0.86 |
| Malware | 0.95 | 0.83 |
| Phishing | 0.36 | 0.78 |
| **Accuracy (4 classes)** | | **70.0%** |
| Safe vs. unsafe accuracy | | 71.7% |

**2. Newer real-world set (48,812 URLs, 2026).** 24,406 popular websites from
Tranco plus 24,406 live malicious links from URLhaus and OpenPhish
([Kaggle](https://www.kaggle.com/datasets/dhrubangtalukdar/real-world-phishing-url-classification-data)).
These websites were removed from the training data.

| | Old model (v1) | New model (v3) |
|---|---|---|
| Accuracy (safe vs. unsafe) | 50.1% | **95.1%** |
| Malicious links caught | 99.1% | **98.0%** |
| Real sites wrongly flagged | 98.8% | **7.7%** |
| Phishing pages caught (OpenPhish) | 88.7% | 66.7% |

The old model "caught" almost everything only because it flagged almost every
link, real sites included. Full numbers: [`results/metrics.json`](results/metrics.json).

The two tests disagree because the Kaggle labels are noisy (for example,
`tools.ietf.org/html/rfc893` is labelled phishing) and its benign URLs are
mostly long article links, while the real-world set is home pages and live attacks.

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
  phishing address can pass, and about 1 in 13 real sites gets flagged
  (for example `bbc.co.uk/news`).
- Phishing is the weakest class: one in three live OpenPhish pages is missed.
- Use it as a learning project and a second opinion, not as your only protection.

## 🔬 Train the model

Download into `data/`:

| File | Source |
|---|---|
| `malicious_phish.csv` | [Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (651,191 URLs) |
| `tranco.csv` | [Tranco top 1M](https://www.kaggle.com/datasets/kushagrasharma021/tranco) (CC0) |
| `real_world.csv` (optional test set) | `phishing_url_dataset_unique.csv` from [Real-World Phishing URL data](https://www.kaggle.com/datasets/dhrubangtalukdar/real-world-phishing-url-classification-data) (MIT) |

```bash
python src/train_model.py
```

It takes about two minutes and writes `models/rf_model_v3.pkl`,
`models/label_encoder_v3.pkl` and `results/metrics.json`.

Run the tests with `pip install pytest && pytest`.

## 💻 Technology

Python, Flask, scikit-learn (Random Forest), pandas, tldextract, HTML/CSS/JavaScript,
pytest, GitHub Actions, Docker, Render.

## 📜 License

MIT, see [LICENSE](LICENSE).
