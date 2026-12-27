# CyberSathi — 100 SMS feature extraction attributes

The local engine now attaches a `featureValues` map to each `DetectionResult`. The map has 100 stable keys. Numeric values represent a count, ratio, or boolean (`1.0` = present, `0.0` = absent). A `null` value means the attribute cannot be determined from the inputs currently available to the on-device extractor. Do not convert null to zero when training or evaluating a model.

## Feature groups

| IDs | Group | Feature keys |
|---|---|---|
| 1–10 | Message structure | `character_count`, `word_count`, `average_word_length`, `sentence_count`, `uppercase_ratio`, `digit_ratio`, `special_character_ratio`, `exclamation_count`, `question_mark_count`, `repeated_character_ratio` |
| 11–25 | Social engineering | `urgency_language`, `fear_language`, `account_suspension_language`, `prize_claim_language`, `refund_claim_language`, `advance_fee_language`, `credential_request`, `otp_disclosure_request`, `pin_request`, `cvv_request`, `kyc_request`, `service_loss_threat`, `secrecy_instruction`, `authority_impersonation_language`, `emotional_manipulation` |
| 26–35 | Language and obfuscation | `english_scam_vocabulary`, `nepali_scam_vocabulary`, `romanized_nepali_vocabulary`, `mixed_language`, `spaced_out_words`, `obfuscated_otp`, `leetspeak`, `unicode_lookalikes`, `invisible_unicode`, `misspelling_or_variant_markers` |
| 36–55 | URL and domain | `url_present`, `url_count`, `url_length_max`, `shortened_url`, `http_not_https`, `ip_address_url`, `punycode_domain`, `brand_name_lookalike`, `government_domain_claim`, `suspicious_subdomain`, `embedded_url_credentials`, `unusual_port`, `suspicious_url_parameters`, `redirect_count`, `known_malicious_url`, `domain_age_days`, `domain_reputation_score`, `official_domain_mismatch`, `homograph_domain`, `unknown_destination` |
| 56–65 | Sender | `unknown_sender`, `sender_id_format_numeric`, `sender_name_impersonation`, `trusted_contact_mismatch`, `new_number_claim`, `family_identity_claim`, `sender_history_available`, `sender_consistency_score`, `unusual_sender_format`, `sender_verification_status` |
| 66–75 | Financial fraud | `money_transfer_request`, `payment_request`, `deposit_request`, `advance_payment_request`, `unexpected_refund_claim`, `lottery_payment_pattern`, `wallet_impersonation_claim`, `bank_impersonation_claim`, `financial_amount_count`, `account_unlock_payment` |
| 76–85 | Context and intent | `negative_language`, `protective_advice`, `credential_request_intent`, `informational_intent`, `urgency_plus_money`, `urgency_plus_credential`, `family_plus_new_number`, `family_plus_secrecy`, `reward_plus_payment`, `incomplete_message` |
| 86–90 | Delivery and timing | `received_timestamp_epoch`, `sender_message_frequency`, `similar_message_repetition`, `sender_change_indicator`, `message_burst_count` |
| 91–95 | Sensitive-data patterns | `possible_otp_pattern`, `phone_number_count`, `bank_account_number_pattern`, `email_address_count`, `identity_number_pattern` |
| 96–100 | Evasion and threat intelligence | `hidden_unicode_indicator`, `character_entropy_bits`, `repeated_link_pattern_count`, `threat_list_age_days`, `known_campaign_indicator` |

## Availability and safety boundaries

- The extractor is local and does not make network requests.
- URL redirects, domain registration age, live reputation, sender trust-list membership, sender history, message frequency, timestamps, and threat-list age are `null` unless a future caller supplies trusted local data or a reviewed offline snapshot. They are not guessed.
- `known_malicious_url` and `known_campaign_indicator` are set from the existing offline exact-URL threat list in `LocalDetector`.
- The existing risk classifier remains a conservative signal-combination classifier. The 100 features are exposed for explainability, testing, and future calibration; they are **not** all independently added to the risk score. This avoids double-counting correlated signals and treating weak clues (for example, an HTTP link or an unknown sender) as proof of fraud.
- The known-institution list is a small reviewed reference set, not a complete Nepal banking/government directory. It must be maintained from official sources before being used for trust decisions.
- A URL is never opened or fetched by this extractor. Do not use the extractor's URL flags as proof that a destination is safe.
- Raw SMS text, OTPs, sender values, and complete URLs must remain on-device. Family alerts continue to send only the existing minimal event metadata.

## Tests

Run `tests/run-detector-smoke-tests.sh` after setting `KOTLIN_HOME` or `KOTLIN_STDLIB`. It includes the original seven detector smoke cases plus checks for the 100-feature contract, null external metadata, and the distinction between protective OTP advice and a request to disclose an OTP.
