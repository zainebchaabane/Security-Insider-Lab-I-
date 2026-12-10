
import pickle
import numpy as np
from pathlib import Path

# --------------------------------------------------
# 1. Load the trained Decision Tree
# --------------------------------------------------

model_path = Path("decision_tree.pkl")
vectors_path = Path("golden_test_vectors.npz")
output_path = Path("ddos_dt_integer.h")

with open(model_path, "rb") as f:
    dt = pickle.load(f)

tree = dt.tree_
classes = dt.classes_

assert dt.n_features_in_ == 20, "Expected 20 input features"
assert len(classes) == 2, "Expected binary classifier"
assert np.issubdtype(classes.dtype, np.integer)

print("Model loaded successfully")
print("Nodes:", tree.node_count)
print("Depth:", tree.max_depth)
print("Features:", dt.n_features_in_)
print("Classes:", classes)


# --------------------------------------------------
# 2. Convert float32 features to ordered uint32
# --------------------------------------------------

def float32_to_uint32(values):

    values = np.asarray(values, dtype=np.float32)

    if not np.all(np.isfinite(values)):
        raise ValueError("NaN or infinity detected")

    bits = values.view(np.uint32)

    ordered = np.where(
        (bits & np.uint32(0x80000000)) != 0,
        ~bits,
        bits ^ np.uint32(0x80000000)
    )

    return ordered.astype(np.uint32)


# --------------------------------------------------
# 3. Convert sklearn thresholds to ordered uint32
# --------------------------------------------------

def threshold_boundary(threshold):

    threshold32 = np.float32(threshold)

    if float(threshold32) > float(threshold):
        threshold32 = np.nextafter(
            threshold32,
            np.float32(-np.inf)
        )

    return int(float32_to_uint32([threshold32])[0])


integer_thresholds = {}

for node in range(tree.node_count):

    feature = int(tree.feature[node])

    if feature >= 0:
        integer_thresholds[node] = threshold_boundary(
            tree.threshold[node]
        )

print("Thresholds converted:", len(integer_thresholds))


# --------------------------------------------------
# 4. Load and validate golden test vectors
# --------------------------------------------------

golden = np.load(vectors_path)

X_golden = np.asarray(
    golden["X_selected"],
    dtype=np.float32
)

expected = golden["predictions"]

assert X_golden.ndim == 2
assert X_golden.shape[1] == 20

sklearn_predictions = dt.predict(X_golden)

assert np.array_equal(
    sklearn_predictions,
    expected
), "Golden predictions do not match sklearn"

# Convert all test features to ordered uint32
X_integer = float32_to_uint32(X_golden)


# --------------------------------------------------
# 5. Integer Decision Tree traversal
# --------------------------------------------------

def predict_integer_row(features):

    node = 0

    while tree.children_left[node] != tree.children_right[node]:

        feature = int(tree.feature[node])
        boundary = integer_thresholds[node]

        if int(features[feature]) <= boundary:
            node = int(tree.children_left[node])
        else:
            node = int(tree.children_right[node])

    class_index = int(np.argmax(tree.value[node][0]))

    return int(classes[class_index])


integer_predictions = np.array([
    predict_integer_row(row)
    for row in X_integer
])

agreement = np.mean(
    integer_predictions == sklearn_predictions
)

print("\nInteger validation")
print("Test samples:", len(X_golden))
print("Prediction agreement:", agreement * 100, "%")

assert np.array_equal(
    integer_predictions,
    sklearn_predictions
), "Integer predictions do not match sklearn!"


# --------------------------------------------------
# 6. Generate C header for eBPF
# --------------------------------------------------

def generate_node(node, indent=1):

    pad = "    " * indent

    left = int(tree.children_left[node])
    right = int(tree.children_right[node])

    # Leaf node
    if left == right:

        class_index = int(np.argmax(tree.value[node][0]))
        class_label = int(classes[class_index])

        return [f"{pad}return {class_label};"]

    feature = int(tree.feature[node])
    boundary = integer_thresholds[node]

    lines = [
        f"{pad}if (features[{feature}] <= 0x{boundary:08X}u) {{"
    ]

    lines.extend(generate_node(left, indent + 1))

    lines.append(f"{pad}}} else {{")

    lines.extend(generate_node(right, indent + 1))

    lines.append(f"{pad}}}")

    return lines


header = [
    "#ifndef DDOS_DT_INTEGER_H",
    "#define DDOS_DT_INTEGER_H",
    "",
    "#include <linux/types.h>",
    "",
    "#define DT_NUM_FEATURES 20",
    "",
    "/* Integer Decision Tree generated from scikit-learn.",
    " * Input: 20 ordered float32 values encoded as __u32.",
    " * Output: original sklearn class labels.",
    " */",
    "",
    "static __always_inline int",
    "ddos_dt_predict_integer(const __u32 *features)",
    "{"
]

header.extend(generate_node(0))

header.extend([
    "}",
    "",
    "#endif"
])

output_path.write_text("\n".join(header) + "\n")

print("\nGenerated:", output_path)
print("Header size:", output_path.stat().st_size, "bytes")

print("\nSUCCESS: Integer Decision Tree generated.")
print("All golden predictions match sklearn.")
