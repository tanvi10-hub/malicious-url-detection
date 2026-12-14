# Model files (not stored in Git)

The trained files are kept out of Git and published as assets of the
[v2.0.0 GitHub Release](https://github.com/tanvi10-hub/malicious-url-detection/releases/tag/v2.0.0):

- `rf_model_v3.pkl` - Random Forest (60 trees, depth 16), about 18 MB
- `label_encoder_v3.pkl` - class names (benign, defacement, malware, phishing)

The app downloads them into this folder the first time it starts
(`AUTO_DOWNLOAD_MODELS=true`, the default). To make them yourself, run
`python src/train_model.py` (see the README, "Train the model").

The older `rf_model_v2.pkl` (release v1.0.1) is not compatible with the current
code: it used different features and is the model that called google.com phishing.
