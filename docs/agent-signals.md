# How Agent Trace recognises work that names no agent

Measured on 22 December 2026 with the code in `backend/sil_explorer/agent_signals.py`.

## Data

- **Agents:** 404 pull requests of three public E-AI-MODEL repositories. GitHub records which app opened each one: 390 Codex, 14 Claude.
- **People:** 1,262 merged branches of Flask, Requests and Django from 2015 to 2020, before coding agents.

## What each trace says

| Trace | Codex | Claude | People |
| --- | ---: | ---: | ---: |
| Pace: 5 or more commits, half of them within 3 minutes of the one before | 60% | 0% | 1.0% |
| Order: 5 or more commits that switch at least twice between making and checking | 50% | 7% | 1.1% |
| Both | 48% | 0% | 0.1% (1 of 1,262) |

A day with commits in 14 or more different hours: 5 of 36 days for the account that Codex used, 0 of 8,430 person-days in the three older projects.

## Blind test

Everything that names an agent was taken out: app, account, branch prefix, labels and closing line. The habit of the account was not used either.

| | Still recognised | Right name | No name | Wrong name |
| --- | ---: | ---: | ---: | ---: |
| Codex | 221 of 390 | 148 | 73 | 0 |
| Claude | 2 of 14 | 2 | 0 | 0 |

## What this does not show

- The limits were chosen on the same data, so other repositories can give other numbers.
- All agent work comes from one account. Claude is recognised poorly without a name, and 14 pull requests are few.
- The text of a pull request was not tested on work of people; Git does not hold it. Neither was the habit of an account.
- The rules for a supplied log use the same idea and were not measured. A script leaves the same traces, and the question says so.

The kinds of work (plan, search, analyse, make, check, combine) are the six groups of the worker catalogue of EAIwork.
