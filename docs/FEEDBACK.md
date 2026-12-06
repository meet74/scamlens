# "Was this right?" feedback

Family Guard promises that nothing you send is stored. Feedback keeps that promise: it records
whether a verdict was right, and never what was checked.

## What happens

1. Every verdict gets a random `check_id` (16 random bytes, URL-safe). It is not derived from the message.
2. For at most one hour, in memory only, the server holds one small record for that id: verdict, scam type,
   language, channel, country, the sorted names of the rules and signals that fired, and whether AI review ran.
   Every value comes from a fixed list, so free text cannot get in. The record is lost on restart.
3. The person answers "Yes, right" or "No, wrong". The id is used up at once (a second answer finds nothing)
   and one row is written to the SQLite table `feedback`:
   `day, verdict, scam_type, language, channel, country, signals, ai_review, correct`.
   `day` is a date with no time. There is no IP, phone number, user id, text, link, file or sender.
4. Without `FG_FEEDBACK_DB`, nothing is offered, held or written.

Answers are limited per visitor in memory (default 30 an hour): per hashed IP on the web and API, per
phone number or Telegram id on the chat apps. Those keys are never written to disk.

## Where the buttons go

| Channel | Design |
|---|---|
| Web | Two small POST forms under the result (`/feedback`), no JavaScript. Same-origin check as `/check`. |
| API | `check_id` in the verdict, answered with `POST /v1/feedback`. See API.md. |
| Telegram | One extra row of two inline buttons under the verdict, after the follow-up buttons. Telegram has no button limit that matters here. After an answer the row is removed. |
| WhatsApp | See below. |

### WhatsApp

A WhatsApp reply message can carry at most three reply buttons, and a warning verdict already uses all three
(What should I do? / I clicked or paid / How to report). The options were:

* A list message instead of buttons. Rejected: it hides every choice behind a "Choose" menu tap, which makes
  the urgent follow-ups harder to reach for the people who need them most.
* A second message straight after every verdict. Rejected: two messages per check is noisy, and the
  second one arrives out of order often enough to look broken.
* Dropping or merging a follow-up button. Rejected: the follow-ups are the safety feature.

So the follow-up buttons keep the verdict, and the two feedback buttons ride on the next message that has room:
the answer to any follow-up button (the person is already reading and engaged there), and directly on a
"no red flags" verdict, which has no follow-ups. The cost is that someone who never taps a follow-up is not
asked. That is the least intrusive choice, and it leaves the warning path unchanged. The question and buttons
are sent together as one interactive message (the question text is appended to the answer; a very long answer
goes first as plain text and the question follows with the buttons). Button titles are at most 20 characters.

## Reading the results

    python -m scamguard.admin feedback report --from 2026-01-01 --to 2026-01-31

prints CSV counts by verdict x correct x scam_type x language x channel, then a second block with the number
of answers and overall accuracy as users report it. It reports what people said, not measured accuracy:
people answer unevenly, and a "no red flags" verdict is rarely questioned.

## Settings

`FG_FEEDBACK_DB` (for example `/data/feedback.db`). The Oracle backup script copies it with the tenant database.
