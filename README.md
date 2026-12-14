# SafeCircle

A browser-based prototype for helping older adults recognise suspicious text messages. SafeCircle was developed by Aarika Jain as an early-stage digital-safety project.

[Open the demo](https://aarikaisastar.github.io/SafeCircle/) · [View the original source](index.html)

## What the prototype does

- Accepts a message pasted into the web interface.
- Identifies common scam indicators using weighted regular-expression rules.
- Displays a risk score, a verdict and an explanation of each matched indicator in English or Hindi.
- Demonstrates a family-alert interface for high-risk messages and includes a "do not scan" contacts interface.

The project is a message-checking demonstration, not a deployed call-monitoring or emergency-notification service. The family notifications are simulated in the interface.

## Implementation

The prototype uses plain HTML, CSS and JavaScript in a single `index.html` file. Its local checker evaluates eight categories. Each matched category contributes its weight once, regardless of the number of matching patterns in that category.

| Indicator | Weight |
| --- | ---: |
| Authority impersonation indicators | 26 |
| Urgency | 16 |
| Money, OTP or bank-details requests | 26 |
| Prize or lottery indicators | 20 |
| Remote-access requests | 30 |
| Emotional pressure or secrecy | 20 |
| KYC, SIM or account-blocking indicators | 24 |
| Link indicators | 22 |

The local score is capped at 100. A non-empty message without a matched category receives a score of 4. The local verdict thresholds are:

| Score | Verdict |
| --- | --- |
| 0–29 | Likely Safe |
| 30–59 | Suspicious |
| 60–100 | Likely Scam |

The front end first attempts a request to `/api/analyze`. If the request fails or exceeds 15 seconds, the browser-based checker takes over. This repository does not include a server implementation for that endpoint, so a functioning AI backend should not be assumed.

## Illustrative behaviour of the local checker

These examples show expected rule-based scores from the implemented logic; they are not a validation dataset or measured accuracy results.

| Example message | Expected score | Explanation |
| --- | ---: | --- |
| Please call me after lunch. | 4 | No matching category |
| Please share your OTP right now. | 42 | Money/OTP + urgency |
| Police officer: transfer ₹500 immediately. | 68 | Authority + money + urgency |

## Running locally

Open `index.html` in a web browser and try a fictional message. The local checker can operate without a separate analysis server. The page may load some visual assets from external services.

Use fictional examples only. Avoid entering real OTPs, account numbers, passwords, private messages or contact details.

## Testing and limitations

- Preliminary checks used a small set of scam-like and normal messages; systematic classification accuracy has not been measured.
- The score is a heuristic, not a calibrated probability of fraud or a guarantee of safety.
- Legitimate messages can trigger rules, and unfamiliar scam patterns can be missed.
- The interface offers bilingual explanations; detection itself relies largely on English-language patterns.
- Real call scanning, independently validated detection performance and delivery of family notifications are outside the demonstrated functionality.

A future evaluation could use independently labelled examples, compare false positives and missed scams, assess precision and recall, and examine performance on multilingual inputs.

## Project status and attribution

Early-stage student prototype. The original application code is retained in `index.html`. This README was expanded with mentor assistance to document the existing implementation and its limitations; no application code was changed as part of this documentation update.
