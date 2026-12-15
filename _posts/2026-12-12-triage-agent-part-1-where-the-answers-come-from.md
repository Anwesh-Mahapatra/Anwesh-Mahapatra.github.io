---
layout: post
title: "Teaching an AI to triage alerts, part 1: where do the right answers come from?"
date: 2026-12-12 09:00:00 +0530
summary: "My team was asked to start building security agents, so I built one that triages alerts. Before I could ask whether it was any good, I had to answer a harder question: what is the right answer, and who decides it? This is the story of building an answer key the way a real SOC already does, by accident, every day."
tags: [detection-engineering, ai-agents, soc, elastic, evaluation]
---

My team was asked to start building security agents. Threat hunting, triage, the lot. The hype around it is loud, and most of what I read jumps straight to "look, the agent investigated the alert and wrote a lovely summary". That's the easy part. The part nobody shows you is how they know the agent was *right*.

So I built a small SOC triage agent, and then I spent most of my time on a less glamorous question: how do you grade it? Not "does the answer read well", but "did it reach the disposition a real analyst would have reached?" You can't improve what you can't measure, and you can't measure an analyst, human or machine, without an answer key.

This is part one of a short series. Here I build the answer key. In [part two](/2026/12/triage-agent-part-2-my-eval-was-lying-to-me/) I discover my first way of grading it was quietly lying to me.

## The thing everyone skips: ground truth

Say you want to test a triage agent. You feed it an alert, it says "benign" or "malicious", and you check it against... what, exactly?

The tempting answer is to write an answer file by hand. Alert 1 is benign, alert 2 is malicious, and so on. It feels rigorous. It's also fake. No SOC on earth has a tidy file that says "this alert was malicious". What a SOC *does* have is thousands of **closed cases**, each one stamped with the reason an analyst closed it: true positive, benign positive, false positive.

That stamp is the answer key, and it already exists. When an analyst looks at an alert, works it, and closes the case as "benign positive", they have just labelled a piece of data for you. [Elastic's own security team runs their AI triage this way](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents): they compare the AI's verdict against the analyst's close reason on past cases, and tune from the gap. Microsoft's big public incident dataset, [GUIDE](https://arxiv.org/abs/2407.09017), is labelled the same way, from real customer triage decisions.

So the plan wrote itself. Don't invent answers. Generate real alerts, let an analyst close them with a reason, and freeze those decisions into a dataset. The analyst's disposition *is* the ground truth.

The catch is that I don't have a production SOC to borrow alerts from. So I had to manufacture a small one.

## A lab that makes real alerts

The lab is deliberately boring and real, not a toy. The pieces:

- **A throwaway Windows machine** (Windows Sandbox) that generates genuine Windows activity, shipping its logs into Elastic with Sysmon and Winlogbeat. An idle Windows box is surprisingly noisy, which is exactly what a real host is.
- **A fake-but-believable IT tool** I called KestrelCare, the "IT agent" of a fictional company, Kestrel Freight. It does the boring things real IT tools do: adds a Windows Defender exclusion for its own folder, installs a scheduled task that runs as SYSTEM, and runs inventory commands like `whoami /all`. All completely benign, all authorised.
- **Simulated attacks** that are the evil twins of those same actions. An attacker also adds Defender exclusions, also makes SYSTEM scheduled tasks, also runs `whoami`.
- **Elastic's detection rules** firing alerts on all of it, and grouping those alerts into **cases**, the SOC's unit of work.

The important design choice is in that twin idea. The benign tool and the attack trip the **same detection rule**. A Defender-exclusion alert from KestrelCare and a Defender-exclusion alert from the simulated attacker land under the same rule name. That matters, because it stops the agent from cheating. If "benign" and "malicious" always came from different rules, the agent could just memorise rule names and score full marks while learning nothing. By pairing them on the same rule, the only way to tell them apart is the evidence: who ran it, from where, in what sequence. That's the actual job.

## The analyst closes the queue

With alerts flowing, I did the Tier-1 work by hand: opened each case, read the evidence, and closed it with a disposition. Benign IT activity closed as **benign positive**; the simulated attacks, confirmed, closed as **true positive**.

![A queue of fifteen closed Elastic cases, each tagged true positive or benign positive](/assets/img/agentic-soc-eval/closed-cases.jpg?v=3)
*Fifteen closed cases. The `[TP]` and `[BP]` prefixes are just for me; the real label lives in a required "Analyst close reason" field on each case.*

Here's one case opened up. Notice there's no magic. It's a short note and a disposition, exactly what a real analyst leaves behind:

![An Elastic case showing an analyst comment and a true-positive close reason](/assets/img/agentic-soc-eval/case-close-reason.jpg?v=3)
*The attacker twin: `whoami` spawned by WmiPrvSE.exe. "Owner did not perform this; confirmed malicious → true positive." That sentence, and that dropdown, are the answer key.*

To make the close reason reliable I made it a required dropdown on the case, with three fixed options. You can't close a case without picking one, and you can't fat-finger a typo that quietly drops the case from the dataset. Small thing, saved me later.

## Two mistakes that taught me more than the successes

Two things went wrong on the way, and both are worth writing down, because they're the kind of thing a tutorial never mentions.

**The agent cheated, and it was my fault.** My first dataset was useless. The agent called real attacks benign, confidently. When I read its reasoning, it was literally saying "this is an Atomic Red Team test, so it's benign". The simulation tool I used writes its own name into the logs as it runs, and PowerShell's script-block logging dutifully recorded it. So the logs around every attack contained the word that gave the game away. Then I found the mirror image: my benign generator also wrote its own bookkeeping into the logs, including a field that literally said `expected_verdict: benign`. A real host never narrates whether its own activity is good or bad. These breadcrumbs were an artefact of my lab, not real telemetry, so I stripped them out at export time: the agent now sees the process, the command line, the parents and the network, but not the harness talking to itself.

The lesson generalises: **if your eval data contains a shortcut to the answer, the model will find it, and your great score is a lie.** Half the work in a good eval is noticing those shortcuts before they flatter you.

**I grouped the cases wrong.** My first instinct was to group all of a host's alerts into one case. On a single lab machine, that put benign KestrelCare alerts and attacker alerts into the *same* case. One case, one disposition, but two different answers inside it, impossible to label honestly. I checked how the real products do it: Microsoft Sentinel, [by default](https://learn.microsoft.com/en-us/training/modules/security-monitoring-automation-solutions/4-create-custom-analytics-rules-detect-threats), makes one incident per alert; Google SecOps [groups by shared entity within a time window](https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-alerts/alert-grouping-mechanism-admin). Neither dumps everything on a host into one bucket. So I switched to **one alert, one case, one verdict**. That's also what I actually see at work: one alert per case, not a mega-case.

## Freezing it into a dataset

Once the cases were labelled, a small script pulled each alert out of Elastic along with the logs around it, attached the analyst's disposition as the answer, and wrote it out as a frozen dataset. Deliberately, the agent's half of each example contains the alert and the surrounding evidence, and *nothing* about the verdict or the analyst's notes. The answer is kept on the other side of the wall.

I uploaded it to LangSmith, which is where I run and score the experiments. Fifteen examples, eight benign and seven malicious, each one a real alert with a real analyst decision behind it.

![The triage dataset in LangSmith: fifteen examples with benign and malicious reference answers](/assets/img/agentic-soc-eval/dataset.jpg?v=3)
*The frozen dataset. "Reference Outputs" is the analyst's disposition. The agent never sees it; the scorer does.*

Fifteen isn't a lot, and I'm not pretending it is. But it's fifteen *honest* examples, where benign and malicious look alike on the surface, so the number it produces means something.

One caveat I only spotted later: in four places, two different rules fired on the *same* log event, so the fifteen alerts come from eleven distinct events. A wrong call on one of those events counts as two misses. Worth knowing before you read too much into a one- or two-point change.

## The first score

Then the moment of truth: run the agent over all fifteen, compare its verdict to the analyst's, and see.

![The first evaluation in LangSmith: 67% verdict accuracy, 100% investigated](/assets/img/agentic-soc-eval/first-eval.jpg?v=3)
*First run. It always investigated before deciding (good), and got the verdict right about two times in three.*

Sixty-seven percent. Honestly, a fair first number for a problem where the benign and malicious cases trip the same rules. And the "always investigated" column mattered to me as much as the accuracy: it means the agent searched the logs before deciding, instead of guessing from the alert and writing a confident paragraph. A fluent answer with no investigation behind it is the most dangerous thing an AI can do in a SOC, so I score for it on purpose.

## The failure that didn't sit right

I started reading the ones it got "wrong", and one of them bothered me. On an alert the analyst had closed as a real attack, the agent had supposedly answered "benign". But when I opened its actual reasoning, it had written:

> Verdict: SUSPICIOUS — Escalate for Review / Strong Malicious Indicators

![The agent's reasoning on a failed case, flagging strong malicious indicators](/assets/img/agentic-soc-eval/failing-trace.jpg?v=3)
*This is scored as a miss. Read what the agent actually wrote. It did not think this was benign.*

That is not an agent calling an attack benign. That is an agent that spotted the attack, flagged it, and asked for a human, and somehow my scoreboard recorded "benign". Which means the problem wasn't only the agent. Something was wrong with how I was *measuring* it.

That's [part two](/2026/12/triage-agent-part-2-my-eval-was-lying-to-me/): the eval that was lying to me, and the one-line idea from production that fixed it.

---

*This is a personal lab on my own machine, with benign activity and simulated attacks I ran myself. Nothing here touches a client environment.*
