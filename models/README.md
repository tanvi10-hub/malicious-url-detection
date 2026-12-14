# Model files (not stored in Git)

The trained files are kept out of `main` and stored on the
repo's [`model-files` branch](https://github.com/tanvi10-hub/malicious-url-detection/tree/model-files):

- `rf_model_v3.pkl` - Random Forest (60 trees, depth 16), about 18 MB
- `label_encoder_v3.pkl` - class names (benign, defacement, malware, phishing)

The app downloads them into this folder the first time it starts
(`AUTO_DOWNLOAD_MODELS=true`, the default). To make them yourself, run
`python src/train_model.py` (see the README, "Train the model").

The older `rf_model_v2.pkl` (GitHub release v1.0.1) is not compatible with the current
code: it used different features and is the model that called google.com phishing.
