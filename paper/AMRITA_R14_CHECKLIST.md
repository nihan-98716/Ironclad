# Amrita Vishwa Vidyapeetham (Regulation R.14) & Elsevier SCP Submission Checklist

**Target Venue:** *Science of Computer Programming (SCP) — Software Track (Original Software Publications, Elsevier)*  
- ISSN: `0167-6423` | SCImago 2025: **Q3** | Indexing: **Scopus + Web of Science SCIE** | Cost: **\$0 Subscription APC** (choose **Subscription** publishing model, NOT Open Access, during submission).

---

## 1. Pre-Submission Repository & Archival Steps
- [ ] **Push clean `v3.0.0` tag to GitHub:** Verify `ironclad.db` is untracked/ignored (`.gitignore` already configured) and all 88/88 tests pass in GitHub Actions (`.github/workflows/ci.yml`).
- [ ] **Mint a permanent Zenodo DOI:** Connect the GitHub repository to [Zenodo](https://zenodo.org/), create GitHub release `v3.0.0`, and copy the generated Zenodo DOI (required by Elsevier SCP Code Metadata Table row **C2**).
- [ ] **Update `CITATION.cff`:** Add real author names, ORCIDs, GitHub repository URL, and Zenodo DOI.

## 2. Manuscript Finalization (`paper/ironclad_scp_osp.tex`)
- [ ] **Replace author placeholders:** Fill in `[Author 1]`, `[Author 2]`, `[Faculty Advisor]`, and corresponding email `[advisor.email@amrita.edu]`.
- [ ] **Update Code Metadata Table:** Populate **C2** (GitHub URL + Zenodo DOI) and **C9** (support email).
- [ ] **Optional Live-LLM Appendix:** All numbers in the current manuscript are 100% verified offline deterministic measurements. If you later run live API benchmarks (e.g., Gemini / OpenAI / Llama), add them as an optional Section 4.4 subsection without altering the verified offline reproducibility tables.
- [ ] **Elsevier Editorial Manager Template Note:** The current `.tex` is self-contained and compiles directly on standard TeX Live / Overleaf (`article` class). When uploading to Elsevier Editorial Manager, you may optionally switch `\documentclass[10pt,a4paper]{article}` to `\documentclass[preprint,12pt]{elsarticle}` on Overleaf (where `elsarticle.cls` is pre-installed).

## 3. Amrita Vishwa Vidyapeetham Regulation R.14 Compliance
Per **Amrita B.Tech. Regulations 2023 (R.14.1–R.14.3)**:
- [ ] **Student Co-Author Limit:** Keep $\le 2$ student authors on the paper to qualify for the full **10 bonus marks** (if $>2$ students, bonus marks are split).
- [ ] **Mandatory Affiliation & Advisor:** Include your **Faculty Advisor** as co-author and list **Amrita Vishwa Vidyapeetham** as the institutional affiliation.
- [ ] **Department Chair Consent:** Obtain written/email approval from the Department Chairperson before submission (required under R.14).
- [ ] **Eligible Course Mapping:** Identify the $\le 4$-credit regular course to which the R.14 bonus marks will be applied upon acceptance/publication.
- [ ] **Keep Proof of Submission & Indexing:** Save the Elsevier Editorial Manager submission receipt, acceptance letter, and Scopus/SCImago Q3 listing screenshot for the Dean of Engineering / Controller of Examinations submission.
