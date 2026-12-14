# Model files

Trained files for [malicious-url-detection](https://github.com/tanvi10-hub/malicious-url-detection)
(kept on this branch so `main` stays small). The app downloads them automatically.

Current (used by `main` since December 2026):

- `rf_model_v4.pkl` - Random Forest, 60 trees, depth 16, 41 URL features (scikit-learn 1.8.0),
  trained with PhishTank data up to October 2026 and PhiUSIIL
- `label_encoder_v4.pkl` - class names: benign, defacement, malware, phishing

Previous: `rf_model_v3.pkl` / `label_encoder_v3.pkl` (31 features).

Made with `python src/train_model.py`; results are in `results/metrics.json` on `main`.
