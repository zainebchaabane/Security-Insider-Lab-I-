import numpy as np
import subprocess

# Load golden test vectors
data = np.load("model/golden_test_vectors.npz")
X = data["X_selected"]
expected = data["predictions"]

# Convert float32 values to ordered uint32
def float32_to_uint32(values):
    values = np.asarray(values, dtype=np.float32)

    if not np.all(np.isfinite(values)):
        raise ValueError("NaN or infinity found")

    bits = values.view(np.uint32)

    ordered = np.where(
        (bits & np.uint32(0x80000000)) != 0,
        ~bits,
        bits ^ np.uint32(0x80000000)
    )

    return ordered.astype(np.uint32)

encoded = float32_to_uint32(X)

# Prepare input for the C program
input_text = "\n".join(
    " ".join(map(str, row))
    for row in encoded
)

# Run C Decision Tree
result = subprocess.run(
    ["./test_dt"],
    input=input_text,
    text=True,
    capture_output=True,
    check=True
)

actual = np.array(
    [int(x) for x in result.stdout.split()],
    dtype=np.int32
)

# Compare predictions
matches = np.sum(actual == expected)

print("Total samples:", len(expected))
print("Matching predictions:", matches)
print("Mismatches:", len(expected) - matches)
print("C predictions:", actual[:10])
print("Expected:", expected[:10])

if np.array_equal(actual, expected):
    print("\nSUCCESS: All 100 predictions match!")
else:
    print("\nFAILURE: Predictions differ.")
    for i in np.where(actual != expected)[0]:
        print(
            f"Sample {i}: C={actual[i]}, "
            f"Python={expected[i]}"
        )

