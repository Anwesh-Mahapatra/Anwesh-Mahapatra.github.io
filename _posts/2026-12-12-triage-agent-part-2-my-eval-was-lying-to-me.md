---
layout: post
title: "Teaching an AI to triage alerts, part 2: my eval was lying to me"
date: 2026-12-12 12:00:00 +0530
summary: "My triage agent scored 67%. Then I read the failures and realised some of them weren't the agent's fault at all. My scorer was reading the wrong thing. This is how production grades a triage agent, the small change that fixed mine, and why the three failures that remained turned out not to be mistakes."
tags: [detection-engineering, ai-agents, soc, langsmith, evaluation]
---

In [part one](/2026/12/triage-agent-part-1-where-the-answers-come-from/) I built a triage agent, built an answer key from real analyst decisions, and ran the first eval. It scored 67%. Then I read the failures, and one of them refused to make sense: on a real attack, the agent had clearly written "SUSPICIOUS — Escalate for Review / Strong Malicious Indicators", and my scoreboard had recorded it as "benign".

An agent flagging an attack and asking for a human is not an agent saying "benign". So before I touched the agent, I had to ask an uncomfortable question: was my scoreboard even measuring the right thing?

It wasn't.

## My eval never read the verdict

Here's the embarrassing part. My scorer checked exactly **one** thing: did the agent press the "isolate this host" button? If yes, it wrote down "malicious". If no, it wrote down "benign".

That sounds reasonable for about five seconds, until you remember how real triage works. An analyst can be certain something is malicious and *still* not pull the host off the network. Maybe it needs a second pair of eyes. Maybe isolating a server at 2am is worse than watching it for ten minutes. Deciding "this is malicious" and deciding "rip it off the network right now" are two different decisions.

My agent had done exactly that: concluded the activity was a real attack, and chosen to escalate to a human rather than auto-isolate. My scorer saw "didn't isolate" and stamped "benign" on top of the agent's actual words. The agent never said benign. I put that word in its mouth.

So that 67% was a mix of two completely different things: real agent mistakes, and cases where my ruler was bent. You cannot fix an agent while your ruler is bent, because you can't tell which failures are real.

## How production actually grades this

I went and looked at how [Elastic's security team structures their triage agent](https://www.elastic.co/security-labs/alert-triage-agentic-soc-elastic-workflows), because they run it in their own SOC. Their agent doesn't answer in a paragraph you have to interpret. It fills in a small, fixed form:

- **Verdict:** true positive or false positive (the disposition)
- **Assessment:** malicious, suspicious, unknown or benign (how it reads the activity)
- **Confidence:** high or low

The action, closing or escalating or isolating, is a *separate* decision that comes after, and is often gated on that confidence. The verdict is a stated field, not something you reverse-engineer from what button got pressed.

That's the whole fix, in one sentence: **make the agent state its verdict, and grade the stated verdict, not the action.** Separate "what do you think" from "what did you do".

## The change (and I wrote it this time)

I'm not a strong coder, and I'm trying hard not to accumulate what people are calling cognitive debt, where you ship AI-written code you can't actually explain. So I did this one hands-on, in small pieces I could reason about.

The shape of it:

1. I defined a fixed structure for the agent's answer: `verdict`, `assessment`, `confidence`, `recommend_isolate`, and a one-line `reason`. Think of it as a form the agent has to fill, instead of a free-text essay.
2. I told the agent framework to force the final answer into that form (LangChain calls this a response format).
3. I rewrote the scorer to read `verdict` straight off the form and compare it to the analyst's close reason. The analyst has three options (true positive, benign positive, false positive), so a true positive counts as "malicious" and both benign positive and false positive count as "benign". The isolate recommendation became its own separate score, where it belongs.

The mental model I can now draw on a whiteboard, which is the whole point:

> alert → agent investigates → agent fills in the verdict form → scorer reads the `verdict` field → compares to the analyst's disposition.

No more guessing the verdict from an action. The agent says what it thinks, in a field, every time.

## The result

I re-ran it as a fresh experiment on the same fifteen alerts. To be precise about what changed: the scorer, and also the agent, because it now fills in a form and *recommends* isolation instead of pressing the isolate button itself. Keep that in mind when you read the result.

![The eval after the fix: 80% verdict accuracy, with assessments shown](/assets/img/agentic-soc-eval/eval-after-fix.jpg?v=3)
*After the fix. The "Outputs" column now shows the agent's real read, benign, suspicious or malicious, and verdict accuracy went from 0.67 to 0.80.*

Sixty-seven to eighty. But the number isn't the interesting part. LangSmith lets you put the two runs side by side, and that's where you see what actually happened:

![LangSmith comparing the baseline and fixed experiments side by side](/assets/img/agentic-soc-eval/compare.jpg?v=3)
*Baseline (A) vs fixed (B). Three rows flipped from red to green, and one flipped from green to red.*

And here is the single row that started this whole thing, before and after, for the same alert:

![The same alert scored two ways: old output benign, new verdict malicious](/assets/img/agentic-soc-eval/before-after-outputs.jpg?v=3)
*Same alert. On the left, my old eval recorded "benign". On the right, the agent's actual verdict: malicious, assessment suspicious. The reference answer is malicious. The agent was never wrong here. My measurement was.*

Here is exactly where the 67% → 80% came from, because the honest version is more useful than the tidy one:

- **Two rows were my scorer's fault.** Both are the same log event (an attacker adding a Defender exclusion, which fired two rules). In both, the agent had flagged it as suspicious and escalated it to a human; my old scorer turned that into "benign".
- **One row the agent got right this time.** A benign PowerShell alert that it had wrongly isolated in the first run, it now called benign.
- **One row the agent got wrong this time.** A benign Defender-exclusion alert it had called benign before, it now flagged as malicious.

Three gained, one lost. So the fix to my measurement is real, but not every point in that jump was the scorer. Both runs were also single passes, and in the first run the agent gave *different* answers to the two alerts from the same benign Defender event. Same evidence, different verdict. From now on I run every experiment three times before I trust a one- or two-row change.

## The failures that were real, and not mistakes

After the fix, three failures remained (two of them are one log event that fired two rules). All three the same shape: the agent flagged **benign** KestrelCare activity as a real positive. False alarms. And this is the part I find genuinely interesting, because they are not stupid mistakes.

Read what the agent said about one of them:

> ...the script added a Windows Defender exclusion, created a task to run as SYSTEM every 30 minutes, immediately executed it, and the resulting SYSTEM process ran `whoami /all` and `net localgroup administrators` — a classic post-exploitation enumeration sequence. While the script name resembles a legitimate tool, the AV exclusion tampering plus privilege escalation and system reconnaissance strongly indicate malicious activity.

Every word of that is correct. KestrelCare, my benign IT tool, really does add a Defender exclusion, really does make a SYSTEM scheduled task, really does run reconnaissance commands. On the logs alone, that behaviour looks just like an attacker's. A Tier-1 analyst seeing it for the very first time, with no context, would escalate it too.

So why does the answer key say benign? Because the analyst who closed it as benign **already knew** KestrelCare was an approved tool. They had the context. My agent is behaving like an analyst on day one with no memory of the place; the label comes from an analyst who has the institutional knowledge of what's normal here.

That reframes the problem completely. The three false positives aren't a reasoning failure to prompt my way out of. They're a **missing knowledge** failure. The agent needs what a real analyst has: memory of past decisions, and an inventory of what's sanctioned. That's where the next part goes, and it happens to be a big part of what Elastic credits for [taking their own triage from 60% to 92%](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents): give the agent the history of closed cases to compare against.

## The actual skill

If there's one thing this series has taught me, it's that the valuable part was never writing the agent. Anyone can wire up an agent now. The skill is sitting with the failures and being able to answer a harder question: *is this the agent being wrong, or me measuring it wrong?* Two of my five original misses were a bent ruler. The rest were real, and the ones I read closely were the agent reasoning sensibly from incomplete knowledge.

That's the job. Not generating a verdict, but knowing whether to trust it, and knowing where the number came from. Part three: giving the agent a memory.

---

*Personal lab, my own machine, benign activity and simulated attacks I ran myself.*
