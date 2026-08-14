import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from dataset import BENIGN, MALICIOUS

X = BENIGN + MALICIOUS
y = [0] * len(BENIGN) + [1] * len(MALICIOUS)

model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        min_df=1,
        sublinear_tf=True
    )),
    ("clf", LogisticRegression(max_iter=2000, class_weight="balanced"))
])

model.fit(X, y)
joblib.dump(model, "model.joblib")

print(f"Model trained on {len(X)} examples.")
print("Saved: model.joblib")
