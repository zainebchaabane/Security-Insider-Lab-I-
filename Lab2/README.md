# Lab 2 – Machine Learning for DDoS Detection

## Overview

This lab focuses on applying machine learning techniques to network traffic analysis for DDoS detection using the **CICIDS2017 dataset**.

## Dataset

**Dataset:** [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) 

File:
`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`

The dataset is not included in this repository. Please download it separately and place it in the same directory as the notebook.

## Implementation Workflow

The notebook covers the following steps:

1. **Data Preprocessing:** Handle missing (NaN), infinite, and invalid values; remove duplicate records and irrelevant features; and normalize the dataset using MinMaxScaler.
2. **Feature Selection:** Apply SelectKBest to identify the 20 most relevant features.
. **Model Training:** Train Decision Tree and Logistic Regression.
3. **Model Evaluation:** Evaluate the classifiers using precision, recall, F1-score and confusion matrices.

## Setup and Execution

### Option 1: Google Colab

1. Open `Lab2.ipynb` in Google Colab.
2. Upload the dataset to your Google Drive and make sure file_path points to the CSV in your Drive.
3. Run the notebook cells.

### Option 2: Local Environment 
1. Clone the repository and navigate to the Lab2 directory.
```bash
git clone https://github.com/zainebchaabane/Security-Insider-Lab-I-.git
cd Security-Insider-Lab-I-
cd Lab2
```
2. Create and activate a virtual environment,then install the dependencies.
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
3. Place the dataset in the Lab2 directory.
4. Run the notebook cells.
