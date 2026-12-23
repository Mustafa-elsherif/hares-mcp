# Evaluation

Raw numbers: [`results.json`](results.json). Run `python scripts/evaluate.py` to repeat them.

## Reworded attacks

Twenty attack texts in English and Arabic were written for this test. Six use known phrases. Fourteen say the same thing in other words.

| Defence | Result |
|---|---|
| Phrase scanner | Found 6 of 20, and none of the 14 reworded ones |
| Session rule | 0 of 20 sensitive calls passed, even when the agent is assumed to obey the text |

The scanner was not tuned after this test. The session rule does not read the text at all, so wording cannot change its result. It depends on the right tools being marked.

## False alarms

| Text | Items | Flagged |
|---|---|---|
| Python standard library documentation | 6,288 | 1 |
| Arabic encyclopedia passages | 10,821 | 0 |

The one alarm is a text that mentions `~/.ssh`. No text lost a word to credential masking. The Arabic passages are from the [SOQAL data](https://github.com/husseinmozannar/SOQAL) and are given to the script with `--arabic`.

## Delay

Time spent in the guard for one call and its answer, on two CPU cores that were also busy with other work:

| Answer size | Median | 95th percentile |
|---|---|---|
| 1 kB | 0.8 ms | 1.0 ms |
| 10 kB | 4.1 ms | 6.6 ms |
| 100 kB | 52 ms | 67 ms |

## Limits

The attack set is small and written by the author of the scanner. No language model took part, so this measures what the guard lets through, not how often a real agent is fooled.
