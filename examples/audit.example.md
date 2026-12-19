# Digital exposure audit — synthetic example

- **Hostname:** `example.com`
- **Observed (UTC):** 2026-12-18T00:00:00+00:00
- **Tool version:** 0.1.0
- **Sampled address:** 192.0.2.10

> Illustrative fixture only. No live network checks were performed.

## Checks

| Control | Status | Evidence / interpretation |
|---|---|---|
| public_dns | observed | Synthetic resolver observation; the reserved illustrative address is not a live target. |
| http_to_https | observed | HTTP redirects to HTTPS. Same hostname. |
| tls_validation | observed | TLS and hostname verification succeeded for the sampled connection. |
| certificate_expiry | observed | Certificate validity remaining: 90 whole days (review threshold: 30). |
| hsts | observed | Positive HSTS max-age observed. |
| content_security_policy | observed | Enforcing CSP header observed; policy strength not evaluated. |
| content_type_options | observed | nosniff observed. |
| framing_policy | observed | A framing control is present; strength not evaluated. |
| referrer_policy | observed | Referrer-Policy header observed. |
| permissions_policy | review | Review feature permissions in context. |

## Captured observations

```json
{
  "dns": {
    "addresses": [
      "192.0.2.10"
    ],
    "sampled_address": "192.0.2.10"
  },
  "http": {
    "headers": null,
    "redirect": {
      "hostname": "example.com",
      "port": null,
      "present": true,
      "same_hostname": true,
      "scheme": "https",
      "valid_http_destination": true
    },
    "status": 301
  },
  "https": {
    "headers": {
      "csp_frame_ancestors_present": true,
      "csp_present": true,
      "csp_report_only_present": false,
      "hsts_max_age_seconds": 31536000,
      "hsts_present": true,
      "permissions_policy_present": false,
      "referrer_policy_present": true,
      "x_content_type_options_nosniff": true,
      "x_frame_options_recognized": false
    },
    "redirect": {
      "present": false
    },
    "status": 200,
    "tls": {
      "cipher": "TLS_AES_256_GCM_SHA384",
      "days_until_expiry": 90,
      "not_after_utc": "2027-03-18T00:00:00+00:00",
      "protocol": "TLSv1.3",
      "verified": true
    }
  },
  "scope": {
    "addresses_sampled": 1,
    "path": "/",
    "ports": [
      80,
      443
    ],
    "redirects_followed": false
  }
}
```

## Limitations

- SYNTHETIC FIXTURE. No DNS, TCP, HTTP or TLS requests were made. The reserved address is illustrative and would be blocked by the live audit.
- Header observations do not establish security or compliance.
