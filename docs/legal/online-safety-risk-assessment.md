# Online Safety Act: illegal content risk assessment (draft)

**Status: draft for the operator to review, complete and sign.** Not legal advice.
Use Ofcom's [risk assessment guidance and tool](https://www.ofcom.org.uk/online-safety/check-how-to-comply)
to confirm each step.

- Service: Secure Food Blog, a user-to-user service (members post recipes, photos and comments that others can see).
- Provider: the person named in `OPERATOR_NAME` (an individual in the UK).
- Deadline: within three months of launch, then reviewed at least yearly and before any significant change (for example adding direct messages or live chat).
- Date of assessment: ____ · Reviewed by: ____ · Next review: ____

## 1. The service and its users

| Factor | This service |
|---|---|
| User base | Small, UK-focused, free, adults and teenagers 13+ (terms); no age verification |
| Functionality | Public recipes with photos and an optional YouTube link; public comments; follow; block; report. **No** private messaging, group chat, live streaming, file sharing beyond photos, or anonymous posting (an account and confirmed email are required) |
| Discovery | Browse, tag filter and text search of recipes; no recommendation algorithm; no user search by name |
| Business model | None (no payments, ads or monetisation) |

## 2. Kinds of illegal harm and likelihood

Ofcom asks providers to consider each kind of priority illegal content. For each, record the risk level and why.

| Kind of illegal harm | Risk | Reason |
|---|---|---|
| Terrorism | Low | No messaging or groups; public posts are moderated after reports |
| Child sexual exploitation and abuse (CSEA), including grooming | Low-medium | Public comments only, no private messages, but teenagers may use the site: keep direct contact features off |
| Hate, harassment, threats, abuse | Low-medium | Comments allow interaction; block, report and comment controls exist |
| Fraud and scams (fake offers, links) | Medium | Free-text comments can carry links; spam limits apply |
| Intimate image abuse, extreme pornography | Low | Photo uploads are images of food; reports and removal |
| Drugs, weapons, other illegal goods | Low | No marketplace or payments |
| Encouraging or assisting suicide or self-harm | Low | Not a topic of the service |
| Foreign interference, other priority offences | Low | Small, non-political service |

## 3. Measures in place (mapped to Ofcom's codes for small, low-risk services)

| Measure | Where |
|---|---|
| Named person accountable for online safety | The operator (`OPERATOR_NAME`) |
| Terms say how users are protected and how to complain | `/terms` (Rules, Reporting, Complaints and appeals) |
| Easy reporting of content and accounts | Report button on recipes, comments and profiles; admin reports queue |
| Content moderation: review and remove illegal content quickly | Admins hide or delete content, suspend or ban accounts; all actions audit-logged |
| Complaints procedure with timelines | `/terms`: acknowledged within 7 days, decision within 30 days, appeals |
| User controls | Block (hides both ways), turning comments off per recipe |
| Limits that reduce spam and abuse at scale | Daily posting, comment, report and sign-up limits ([docs/limits.md](../limits.md)) |
| Account checks | Confirmed email; one account per person (terms) |
| Records | Audit log of moderation and security events (retention in the privacy notice) |

## 4. Gaps and actions

- [ ] Decide and record who reviews reports and how often (target: at least every 2-3 days).
- [ ] Add "Illegal content" as a report reason so the most serious reports can be reviewed first.
- [ ] Record how to report CSEA to the authorities (NCA via CEOP, or the IWF for images) and terrorist content (Counter Terrorism Policing).
- [ ] Complete Ofcom's children's access assessment (the site allows 13+, so it is likely to be accessed by children) and, if needed, a children's risk assessment.
- [ ] Keep this record and review it yearly.

Sign-off: ____________________ Date: __________
