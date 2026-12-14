# Model files

Trained files for [malicious-url-detection](https://github.com/tanvi10-hub/malicious-url-detection)
(kept on this branch so `main` stays small). The app downloads them automatically.

- `rf_model_v3.pkl` - Random Forest, 60 trees, depth 16, 31 URL features (scikit-learn 1.8.0)
- `label_encoder_v3.pkl` - class names: benign, defacement, malware, phishing

Made with `python src/train_model.py`; results are in `results/metrics.json` on `main`.
