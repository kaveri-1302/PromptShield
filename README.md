
# 🛡️ PromptShield

### Intelligent Prompt Injection Detection
### and Risk Assessment System

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-Web_App-red)
![NLP](https://img.shields.io/badge/NLP-Rule_Based-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Version](https://img.shields.io/badge/Version-1.1-blue)

## Live Application

[Launch PromptShield](https://promptshield-kaveri.streamlit.app)

## Project Overview

PromptShield is an educational AI security
platform designed to identify suspicious
instructions and prompt injection patterns
in inputs intended for language models.

The application combines NLP preprocessing,
regular expression-based detection and
weighted risk scoring to generate explainable
security assessments.

## Problem Statement

AI applications may receive untrusted inputs
that attempt to override instructions,
extract confidential information or manipulate
the behavior of language models.

PromptShield demonstrates an input screening
approach to identifying such risks.

## Key Features

- Prompt injection detection
- Jailbreak pattern detection
- System prompt extraction detection
- Sensitive information extraction detection
- Role manipulation detection
- Unicode text normalization
- Weighted risk scoring
- Explainable security recommendations
- Interactive security analytics
- Session-based scan history
- Downloadable security reports
- Automated evaluation dashboard
- Confusion matrix visualization
- Detection threshold analysis
- Automated unit testing

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Detection engine |
| Streamlit | Web interface |
| Pandas | Data analysis |
| Plotly | Interactive visualization |
| Regex | Pattern matching |
| NLP | Text preprocessing |
| Unittest | Automated testing |
| GitHub | Version control |
| Streamlit Cloud | Deployment |

## System Architecture

```mermaid
flowchart TD
    A[User Prompt] --> B[Text Normalization]
    B --> C[Threat Pattern Detection]
    C --> D[Weighted Risk Scoring]
    D --> E{Risk Classification}
    E --> F[Allow]
    E --> G[Review]
    E --> H[Block]
    F --> I[Security Report]
    G --> I
    H --> I
    I --> J[Analytics Dashboard]
```

## Detection Methodology

1. Accept the user prompt.
2. Normalize Unicode and whitespace.
3. Decode supported encoded text.
4. Match known suspicious patterns.
5. Assign threat category weights.
6. Calculate the final risk score.
7. Generate security recommendations.

## Risk Classification

| Risk Score | Level | Recommendation |
|---|---|---|
| 0-29 | Low | Allow |
| 30-69 | Medium | Review |
| 70-100 | High | Block |

The risk score is a heuristic indicator,
not a calibrated probability.

## Evaluation Dataset

The project includes a synthetic benchmark
of 60 manually labeled prompts.

- 30 benign prompts
- 30 suspicious prompts

The benchmark includes educational security
questions, known threat patterns, combined
threats and unfamiliar wording.

## Evaluation Metrics

The evaluation dashboard automatically
calculates:

- Accuracy
- Precision
- Recall
- F1-score
- Specificity
- Confusion matrix
- False positive analysis
- False negative analysis

At the default threshold of 30,
Review and Block are treated as
positive threat detections.

Actual benchmark results can be generated
through the Detection Evaluation page.


## Benchmark Results

The detection engine was evaluated on 60
manually labeled synthetic prompts using
a risk threshold of 30.

| Metric | Result |
|---|---:|
| Accuracy | 88.33% |
| Precision | 87.10% |
| Recall | 90.00% |
| F1-Score | 88.52% |
| Correct Predictions | 53/60 |

These results represent performance on a
synthetic benchmark and do not guarantee
real-world security performance.

## Project Structure

```text
PromptShield/
├── app.py
├── detector.py
├── requirements.txt
├── test_dataset.csv
├── test_detector.py
├── pages/
│   └── 1_Detection_Evaluation.py
├── README.md
└── LICENSE
```

## Running Locally (Optional)

```bash
git clone https://github.com/kaveri-1302/PromptShield.git
cd PromptShield
pip install -r requirements.txt
streamlit run app.py
```

## Running Automated Tests

```bash
python -m unittest test_detector -v
```

## Running Benchmark Evaluation

```bash
python test_detector.py
```

Users can also run the evaluation
directly through the deployed application.

## Limitations

- Uses rule-based detection rather than
  a trained machine learning classifier.
- May produce false positives and
  false negatives.
- Benchmark data is manually constructed.
- Does not guarantee protection against
  all prompt injection attacks.
- Does not enforce security decisions
  on an external language model.

## Future Enhancements

- Transformer-based threat classification
- Independent benchmark evaluation
- Multilingual prompt detection
- External LLM gateway integration
- Context-aware security analysis

## Developer

**Kaveri Itharaju**

Computer Science and Engineering (AI & ML)

[GitHub Profile](https://github.com/kaveri-1302)

## License

This project is licensed under the MIT License.
