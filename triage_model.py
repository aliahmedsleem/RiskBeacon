"""A local, interpretable priority model for already-collected defensive evidence."""
import math

FEATURES = ("published_match", "static_alert", "unlisted_listener", "changed", "has_location")
MODEL_VERSION = 1


def valid_vector(xs):
    return (isinstance(xs, list) and len(xs) == len(FEATURES)
            and all(type(x) is int and x in (0, 1) for x in xs))


def sigmoid(value):
    return 1 / (1 + math.exp(-max(-60, min(60, value))))


def train(rows, origin):
    if not isinstance(rows, list) or not 12 <= len(rows) <= 5000:
        raise ValueError("Training requires 12 to 5,000 reviewed examples")
    vectors = []
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"features", "priority"}
                or not valid_vector(row["features"]) or type(row["priority"]) is not int
                or row["priority"] not in (0, 1)):
            raise ValueError("Invalid training row")
        vectors.append(([1, *row["features"]], row["priority"]))
    positive = sum(y for _, y in vectors)
    if min(positive, len(vectors) - positive) < 4:
        raise ValueError("Need at least four reviewed examples in each class")
    if origin not in {"synthetic_demo", "local_review"}:
        raise ValueError("Unknown training origin")
    weights = [0.0] * (len(FEATURES) + 1)
    for _ in range(400):
        grad = [0.0] * len(weights)
        for xs, y in vectors:
            error = sigmoid(sum(w * x for w, x in zip(weights, xs))) - y
            for i, x in enumerate(xs):
                grad[i] += error * x
        weights = [w - 0.25 * (g / len(vectors) + (0.025 * w if i else 0))
                   for i, (w, g) in enumerate(zip(weights, grad))]
    return {"algorithm": "logistic_regression", "model_version": MODEL_VERSION,
            "features": list(FEATURES), "weights": [round(w, 9) for w in weights],
            "origin": origin, "training_rows": len(vectors), "validated_for_production": False}


def validate_model(model):
    if not isinstance(model, dict) or model.get("algorithm") != "logistic_regression":
        raise ValueError("Invalid model")
    weights = model.get("weights")
    if (type(model.get("model_version")) is not int or model["model_version"] != MODEL_VERSION
            or model.get("features") != list(FEATURES) or not isinstance(weights, list)
            or len(weights) != len(FEATURES) + 1
            or any(type(w) not in (float, int) or not -20 <= w <= 20 for w in weights)
            or model.get("origin") not in ("synthetic_demo", "local_review")
            or model.get("validated_for_production") is not False):
        raise ValueError("Invalid model schema or weights")
    return model


def priority(model, xs):
    if not valid_vector(xs):
        raise ValueError("Invalid evidence feature vector")
    bias, *weights = model["weights"]
    terms = [w * x for w, x in zip(weights, xs)]
    factors = [{"feature": name, "effect": "raises" if term > 0 else "lowers"}
               for name, term in sorted(zip(FEATURES, terms), key=lambda pair: -abs(pair[1]))
               if abs(term) > 0.0001][:3]
    return {"review_hint": round(sigmoid(bias + sum(terms)), 6), "factors": factors}
