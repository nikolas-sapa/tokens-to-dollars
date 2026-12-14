# Pilot — five-person validation before any launch

Evidence before audience. This pilot decides whether the ledger is worth
promoting at all. It is designed to be able to fail.

## Who

Five practitioners who: (1) already use an LLM in security review or bounty
work, (2) review/triage findings manually today, (3) are not the author.
Mix of harnesses is fine — that's the point. Recruit personally, not by
broadcast; you want people who will answer a day-14 message.

## First value (the activation event)

**Definition:** the participant runs `python3 tools/ledger/ledger.py` against
the sample or their own `memory/ledger.md` and can answer three questions
unaided: what did this cost, what is still pending, what actually paid.

**Measurement:** observed in a 30-minute onboarding call (or screen share).
Timer starts when they clone or open the README. Time-to-first-value must be
**< 5 minutes**. Do not help — if you have to help, that run fails.

**Gate: 4/5 reach first value in < 5 minutes.**

## Return use (the retention event)

**Definition:** within 14 days, the participant runs the ledger on a
*second, separate* review — their own real data, not the sample.

**Measurement:** opt-in local stats (`t2d analytics on` with endpoint
`local` — events never leave the machine: `cmd`, `dur_ms`, `ts`, install
id, nothing else) reviewed together in a day-14 follow-up, plus one direct
question. Self-report alone is acceptable if they decline analytics.

**Gate: 3/5 return within 14 days.**

## Day-14 questions (all five, pass or fail)

1. Did the receipt change a decision? (which one)
2. What did you have to type or fix by hand that the tool should know?
3. If it disappeared tomorrow, what — if anything — would you miss?

## Failure diagnosis (decided in advance)

| Observation | Meaning | Response |
|---|---|---|
| Try but never reach first value | Onboarding broken | Fix first-run path, re-run with fresh five |
| Reach first value, never return | Receipt doesn't change decisions OR logging costs too much | The day-14 questions decide which. If logging cost: reduce capture friction. If decisions: the product thesis is wrong — stop, reassess |
| Return but only for the sample | Toy value only | Same as never-return |

**Explicitly forbidden:** adding skills, features, or harnesses to make the
numbers move. The gates measure the ledger's value, not the catalog's size.

## Anti-metrics

Stars, forks, npm downloads, traffic. Record them, never optimize for them.

## After the gates

Pass both gates → produce the comparison evidence (with/without workflow on
the same sanitized artifacts: FPs accepted, valid-rejected, reviewer time,
token cost — null results included) and the practitioner walkthrough. Only
then channels. Fail → diagnosis table above, honestly, in public if a launch
was ever announced.
