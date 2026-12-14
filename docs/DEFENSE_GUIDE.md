# Defense Guide

## 8-minute demo script
1. (1 min) Problem + the one-score idea. Show Overview of `seed_demo.py` data: score history dropping from the weak "before" to the hardened "after".
2. (2 min) Phishing: paste an Egyptian-dialect scam with a look-alike link → highlighted words, rule reasons, link signals. Then a genuine OTP notice → LOW (hard negative).
3. (1 min) Accounts → ranked priorities; explain `gain ÷ effort`.
4. (1 min) Identity: look-alike handle → HIGH → *Verify* → edit DB row → "modified".
5. (1 min) Incident playbook + awareness simulator → both feed the score.
6. (1 min) Arabic/English switch, mobile width, admin sees aggregates only.
7. (1 min) Honest limits slide.

## Likely questions
* **"Is the AI real?"** Yes: TF-IDF word+char n-grams + logistic regression, trained by `train_phishing_model.py`, hybridized with rules and URL features. Explanations come from occlusion. The data is synthetic, so we report scenario-grouped CV (F1≈0.79) and explicitly reject the leaky 100%.
* **"Why not a transformer?"** Explainability, size and speed; the pipeline is built so a transformer can replace the classifier once real data exists (`AI_MODEL.md` §path).
* **"How is the composite computed?"** `0.7·weighted mean + 0.3·worst domain + incident bump`; unassessed areas excluded and reported as coverage.
* **"Does it spy on users?"** No crawling, no credentials, message text not stored, export + erase endpoints, admin sees aggregates only.
* **"What about real breach data?"** Provider interface; synthetic provider shipped; licensed API is a drop-in.
* **"What would you do next?"** Real corpus + transformer comparison, native Android agent, push alerts, cloud deployment with Postgres, independent pen-test.
