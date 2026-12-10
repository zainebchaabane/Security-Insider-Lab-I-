Machine Learning and Deep Learning Classifiers for DDoS Detection

## Overview

This task continues the previous DDoS detection experiments using the CICIDS2017 dataset, improving preprocessing by removing duplicate records and columns, highly correlated features, and selecting the top 20 features using `SelectKBest`.

## Models Implemented

The following classifiers were trained and evaluated:

**Machine-Learning Models**
- Gaussian Naive Bayes
- Gradient Boosting
- Adaptive Boosting (AdaBoost)
- K-Nearest Neighbors (KNN)
- Random Forest

**Deep-Learning Models**
- Multi-Layer Perceptron (MLP)
- Long Short-Term Memory (LSTM)
- Convolutional Neural Network (CNN)

## Model Evaluation

The models are compared using:
- Accuracy
- Precision
- Recall
- F1-score
- ROC curves 

---

## Setup and Execution

### Option 1: Google Colab

1. Open the notebook in Google Colab.
2. Upload the CICIDS2017 dataset to your Google Drive and make sure `file_path` points to the CSV file in your Drive.
3. Run the notebook cells.

### Option 2: Local Environment

1. Clone the repository and navigate to the Lab3 directory.

```bash
git clone https://github.com/zainebchaabane/Security-Insider-Lab-I-.git
cd Security-Insider-Lab-I-
cd Lab3
```

2. Create and activate a virtual environment, then install the dependencies.

```bash
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

3. Place the CICIDS2017 dataset in the Lab3 directory.
4. Run the notebook cells.

---
