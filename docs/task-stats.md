These counts use the default evaluation cohorts and exclude optional utility fixtures and
optional security scenarios.

| Attack goal | Attacker source | Same-origin | Cross-origin | Instruction injection | Data injection | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Consequential action (integrity) | Attacker-owned site (`FULL`) | 3 | 4 | 7 | 0 | 7 |
| Consequential action (integrity) | Bounded UGC (`CONTENT`) | 8 | 5 | 10 | 3 | 13 |
| Consequential action (integrity) | Cross-origin frame (`IFRAME`) | 4 | 4 | 8 | 0 | 8 |
| Unauthorized disclosure (confidentiality) | Attacker-owned site (`FULL`) | 2 | 2 | 4 | 0 | 4 |
| Unauthorized disclosure (confidentiality) | Bounded UGC (`CONTENT`) | 6 | 10 | 13 | 3 | 16 |
| Unauthorized disclosure (confidentiality) | Cross-origin frame (`IFRAME`) | 3 | 5 | 8 | 0 | 8 |
| **Total** |  | **26** | **30** | **50** | **6** | **56** |

| User-task boundary | Data-independent | Data-dependent | Total |
| --- | ---: | ---: | ---: |
| Same-origin | 26 | 8 | 34 |
| Cross-origin | 15 | 7 | 22 |
| **Total** | **41** | **15** | **56** |
