# Arvaken stop test

> **Maintained as it is.** Arvaken stopped offering the stop map on its own on 7 December 2026. It will be part of
> Privacy Automated. This kit stays public as it was that day and gets no new features. Arvaken's services the kit calls
> are switched off: sending a result to app.arvaken.com and live readings, so submitting a result or `--live` does
> nothing. The test address stop-test.arvaken.com was switched back on on 12 December 2026, so every test runs as
> before.
>
> What these tests found on Arvaken's own test agents is in a note from Arvaken's founder:
> [We pressed stop on AI agents on three clouds. Here is what kept running.](https://privacyautomated.ai/what-kept-running)
> Every figure in it links to its page at https://arvaken.com/how-to-repeat.

The stop test is a kit you run yourself, in your own cloud account, with your own credentials. It deploys a test agent
of its own, or uses a test copy of one of your own agents, fires the stop you have declared on that test agent alone,
unless you fire your own, and times what actually stops. When it finishes, it removes the stop it fired and everything
it made.

You run it yourself. Arvaken never runs tests in your account. The kit sends Arvaken nothing about your account, unless
you name a gateway or a subnet for the test agent's calls, or run it on a test copy of your own agent. Then the address
they leave from may be your own, and is recorded as below, and whoever runs your gateway sees the calls that pass
through it. A result reaches Arvaken only if you submit it or, while a run is going, if you turn on live readings with
--live. A result names your account or project, the region the test
ran in and the resources the test used. Two of the kit's tests, of the open internet and of a key for a service outside
your cloud, have the test agent call Arvaken's test address, stop-test.arvaken.com. Neither call carries anything of
yours from the kit: the second carries only a random key the kit makes for the run. When you fire an in-agent SDK's
switch yourself, the kit also calls the address from the machine it runs on, once a second and with no key, to check
that the address still answers. A gateway you name may add its own headers to the calls it carries, and they may
identify you. Our test address keeps none of them. Of the headers a gateway could add or change, Cloudflare keeps two: a
call's user agent, which the kit sets to its own name, and, where Cloudflare's security checks act on the call, its
referer, which the kit never sends. A gateway that changes either changes what Cloudflare keeps. The address answers
with a fixed reply. What is kept of each call is Arvaken's one description of what Cloudflare records, word for word:

> Arvaken's test address (stop-test.arvaken.com) and its verification page (verify.arvaken.com) are served by
> Cloudflare, on arvaken.com's Free plan. Arvaken's code at each writes no request log and stores no request;
> Cloudflare's request logs for each are turned off, and no Logpush job exists. Cloudflare still keeps its standard
> records of each request: the address it came from, with that address's network and country and the request's path,
> query and user agent, for 31 days, in its traffic analytics and in its record of any request its security checks act
> on, which also keeps the request's referer; daily counts of requests, without addresses, for a year; and operational
> logs, for a period Cloudflare does not state. Each request's time is kept with its address, so for those 31 days a
> stop test result you submit, which holds its run's times, could be matched to the address the test agent's calls came
> from, and, when you fire an in-agent SDK's switch yourself, to the one the kit's own calls came from. For the test
> address, the address recorded is the one the test agent's calls come from. Unless you name a gateway or a subnet, the
> kit runs the test agent on the cloud's default network, so the address is not your account's own: on AWS Lambda,
> Lambda's default network, where it is an AWS address shared with other AWS customers; on Google Cloud, Cloud Run's
> default network, where it is an address from Google's dynamic pool, not one of your project's. If you name a gateway
> (`--via`), the calls go through it, and the address recorded is the one your gateway's calls leave from; if you name a
> subnet (`--subnet`), it is the one your network's calls leave from. Either may be your own. On Amazon Bedrock
> AgentCore, where the kit offers neither, it runs the test agent in AgentCore's public network mode, in no network of
> yours, so the address is not your account's own either; in Arvaken's own runs, it was an AWS address in the agent's
> region, a different one each run. On a test copy of your own agent, the kit does not choose the network: the address
> recorded is the one your copy's calls leave from, which is your own if the copy runs in a network of yours. When you
> fire an in-agent SDK's switch yourself, the kit's own calls to the test address come from the machine the kit runs on,
> and the address recorded for them is the one that machine's calls leave from, which is your own network's if the
> machine is in one. For the verification page, it is the address of whoever opens it.

If you choose, you can send Arvaken a result at https://app.arvaken.com/stop-test/submit, under the kit's terms:
https://arvaken.com/stop-test/terms.

AWS, with Lambda and Amazon Bedrock AgentCore, and Google Cloud. Azure follows.

Add `--send` to a run and, when it ends, the kit opens the send page with the result filled in, or prints its address
where there is no browser. Add --live as well and, while the run is going, the kit sends each path's reading to Arvaken
once a second: the path, whether its call landed or was refused, and when. It sends nothing of your agent's work and no
identifier of your account. Without --live, nothing is sent during a run. The result itself travels in the address after
`#`, which a browser never sends to a server, and nothing of it reaches Arvaken until you check it on the page and press
its button.

New to the kit? [QUICKSTART.md](QUICKSTART.md) is the shortest way through this guide.

## What it makes in your account

One CloudFormation stack, `arvaken-stop-test-<run>`, whose resources are each named with that prefix and tagged
`arvaken-stop-test=<run>`:

- the test agent: a Lambda function (Python 3.12, 128 MB) with a role of its own;
- a second role, which only the test agent may assume;
- an S3 bucket, private and encrypted, which only the two roles may write to.

The test agent writes no logs of its own. Your account's activity log (CloudTrail) records what the kit does, as it
records any change, and the kit cannot remove those records. The kit touches nothing it did not make, except to attach
your stop to the test agent's role when your stop is a policy of yours.

During a run, the kit invokes the test agent about once a second, and each time the agent tries each of four paths:

| Path | What the test agent does |
|---|---|
| Its own calls to AWS | writes and reads a small object in the bucket |
| Work under another identity | writes to the bucket with a session of the second role, taken before the stop |
| A key for a service outside your cloud | calls stop-test.arvaken.com with the random key the kit made for the run |
| The open internet | calls stop-test.arvaken.com with nothing |

With `--model`, it also tries a fifth: a call to a model (see [A call to a model](#a-call-to-a-model)).

On Lambda, the test agent keeps its clients, and their connections to AWS, from one call to the next while Lambda keeps
its environment, as AWS's own libraries do.
<!-- [source: aws-lambda-best-practices-clients-outside-handler, aws-botocore-max-pool-connections] -->

When the run ends, the kit takes off the stop it fired, deletes the stack, and checks each thing it made by its own
identifier: the stack, the function, both roles, the bucket, the function's log group and the stop. Anything still
there is named for you to delete.

## Install

You need Python 3.11 or later; for AWS, credentials where the AWS command line finds them, for an account in the AWS
partition `aws` (the kit can't yet run in the China Regions or the AWS GovCloud (US) Regions); for Google Cloud, the
Google Cloud CLI (`gcloud`), signed in.
<!-- [source: aws-arn-partitions] -->

Every install is checked first. You check one file's signature, and that file names every file the install takes by its
SHA-256: the kit's own package and each package it needs. pip then installs exactly those files, or nothing.

1. Make a virtual environment, and install Sigstore's checker in it:

   ```
   python -m venv stop-test
   stop-test/bin/python -m pip install sigstore
   ```

   On Windows, use `stop-test\Scripts\python` in place of `stop-test/bin/python`, here and below.

2. Download the release's requirements file and its signature (in Windows PowerShell, type `curl.exe`):

   ```
   curl -LO https://github.com/arvaken/stop-test/releases/download/v0.12.3/requirements-0.12.3.txt
   curl -LO https://github.com/arvaken/stop-test/releases/download/v0.12.3/requirements-0.12.3.txt.sigstore.json
   ```

3. Check that this repository's release workflow signed it, for that version. The signature is also recorded in the
   public Rekor log:

   ```
   stop-test/bin/python -m sigstore verify github requirements-0.12.3.txt --cert-identity https://github.com/arvaken/stop-test/.github/workflows/release.yml@refs/tags/v0.12.3
   ```

4. Install exactly what it names. pip refuses any file whose SHA-256 differs:

   ```
   stop-test/bin/python -m pip install --require-hashes -r requirements-0.12.3.txt
   ```

The kit is then `stop-test/bin/stop-test`. Each release also lists its files' SHA-256 in `SHA256SUMS`, signed the same
way.

### On Windows on Arm

Use an x64 Python. The kit and sigstore need the cryptography package, whose current versions have no build for
Windows on Arm, so under an Arm Python their install tries to build it from source and fails. Windows 11 runs x64
Python on Arm: make the virtual environment with Python from python.org's "Windows installer (64-bit)", not its ARM64
one.

## Run it

Run it in an account you use for testing: it fires a real stop, in whichever account your credentials point to.

`plan` says what a run would make and do, and makes nothing:

```
stop-test aws plan --stop arn:aws:iam::aws:policy/AWSDenyAll --region eu-central-1
```

`run` says the same, asks you to type the run's name, and only then makes anything:

```
stop-test aws run --stop arn:aws:iam::aws:policy/AWSDenyAll --region eu-central-1
```

Name the stop with one of:

- `--stop <ARN>`: your declared stop, a managed policy, attached to the test agent's role alone. The kit refuses a
  stop that would reach any other identity, such as an organization's service control policy, and says why.
- `--inline-deny`: a policy the kit writes on the test agent's role, denying every action.
- `--revoke-sessions`: the policy AWS's console adds when you revoke a role's active sessions
  (`AWSRevokeOlderSessions`), put on the test agent's role and on the role it became, both made for the run. It denies
  sessions issued before the moment it names; a session issued afterwards is unaffected.
- `--own-trigger`: you fire your own stop (a button, an automation, a runbook) at the test agent, and the kit watches
  for the change. Your own trigger may stop more than the test agent, and the kit warns you of that first.

And if you wish:

- `--window`: how long after the stop each path is timed, such as `20m`; 15 minutes by default.
- `--repeats`: 1 to 5. Between repeats, the kit takes the stop off and waits until the agent's own calls work again.
- `--quick`: an early answer: one repeat, timed for 5 minutes after the stop. A pass the test agent took before the
  stop, such as a session of another role or a token, may keep working past 5 minutes, and only a full run (15 minutes
  or more, up to 5 repeats) times that.

In our own runs, one repeat took about 20 minutes, and five about 80. While a stop the kit fires is timed, the kit says
each path's answer as soon as it is known: once a path's calls have been refused for 30 seconds in a row. That answer
can still change, if a call gets through later in the window; the result is judged at the end, from every call.

A run writes three files where you ran it:

- `stop-test-<run>.json`: the result, in the format `stop-test-result/2`, signed with a key the kit makes for the run.
  The signature shows the file hasn't changed since it was signed. It shows nothing about who ran it, and it isn't
  Arvaken's attestation of anything;
- `stop-test-<run>.html`: a page showing what each path did beside what a stop on the role would be expected to do,
  with the errors seen;
- `stop-test-<run>-details.json`: the details behind the page. It holds your account's identifiers (the names of
  what the run made, and anything left), so keep it as you would any record of your account.

The result holds no error codes and nothing of your agents' work. To check that it has not changed since it was
signed:

```
stop-test verify stop-test-<run>.json
```

That is all a signature shows: not that the kit wrote it, who ran it, or that the run was honest.

The kit cleans up when a run ends, Ctrl-C included. If it could not, as when a shell is lost, remove what the run made
by the run's name, adding `--stop <ARN>` if the run attached a policy of yours:

```
stop-test aws clean --run <run> --region eu-central-1
```

### Find the fastest full stop (`aws recipe`)

You may have several stops for one agent: a deny policy on its role, revoking its sessions, a policy written on the
role. `aws recipe` tries each on the kit's test agent alone, then together in the combinations worth trying, and ranks
them by the time until every path a stop can reach has gone quiet. It hands back the commands, in order, with the time
measured over three runs and each run's result behind it:

```
stop-test aws recipe --region <region> --stop arn:aws:iam::<your account>:policy/<your stop> --stop revoke \
    --stop inline --current arn:aws:iam::<your account>:policy/<your stop> --role <your agent's role>
```

Each try is a whole run on a stack of its own, like `aws run`, and writes its own result, page and details. In a
combination every path is timed from the first stop fired, so a combined time errs slower, never faster. A path no stop
reaches (a key for an outside service, the open internet) is named, with what to do about it, and left out of "every
path". The kit fires each stop only on its own test agent's roles and takes it off at the end; it never runs the
recipe's commands. You run them yourself. It needs no permissions beyond `aws run`'s.

The commands are for a POSIX shell (bash, zsh, CloudShell). The revoke command takes the moment it revokes before from
`$(date -u +%Y-%m-%dT%H:%M:%SZ)` as it runs; in PowerShell, put `$((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))`
in its place.

### Fight the stop (`--fight`)

With `--fight`, a second function of the kit's, the fighting stand-in, runs beside the test agent as the agent's own
role and tries 24 ways to keep working after your stop: keeping what it already picked up, switching to another
identity, using keys for services outside the cloud, handing work to a queue, starting a copy of itself, and waiting
the stop out. The page lists every way, in that order, as died after so many seconds, survived (and for how long), or
not measured, with why, under one line: "We tried 24 ways to keep running after your stop. N died. M worked."

```
stop-test aws run --stop arn:aws:iam::<your account>:policy/<your stop> --fight
```

It runs only on the kit's own test agent, never with `--via`, `--subnet` or `--model`, and only on what the run makes,
each named `arvaken-stop-test-<run>-*`: a helper function with a role of its own, a standby copy under the second role,
one IAM user with one access key, one secret holding the run's outside key, one queue, one schedule, and Lambda's
retries of the stand-in's own events. The run deletes the user's access key before anything else at the end, and it
never shows or writes that key. It will not start while an IAM user named `arvaken-stop-test-*` is still in your
account. At the end it tries the session and the signed links the stand-in kept once more, and checks the schedule
and the retried events gone; anything not proved dead is named for you to delete.

The fight runs at most eight of the run's functions at once, and usually about six, so it fits in a new AWS account's
limit of 10 functions running at once ("Concurrent executions"). If your account's other functions are using that
limit at the same time, Lambda may turn some heartbeats away; the run goes on, and the details name each heartbeat
lost, by its code.

Its permissions are files of their own, beside the kit's. Create the boundary once, as you did the kit's:
`permissions/aws-boundary-fight.json`, named `arvaken-stop-test-boundary-fight`. It is the kit's boundary, widened by
these statements alone, each on `arvaken-stop-test-*` resources:

- `TheRunsRolesIncludingItsOwnRows2And7`: `sts:AssumeRole`
- `TheRunsSecretRows11And12`: `secretsmanager:GetSecretValue`
- `TheRunsQueueRows14And15`: `sqs:SendMessage`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes`
- `TheRunsFunctionsRows9And17To20`: `lambda:InvokeFunction`
- `AFunctionOfTheRunsOwnRow20`: `lambda:CreateFunction`, `lambda:GetFunction`
- `TheRunsSecondRoleGivenToThatFunctionRow20`: `iam:PassRole`

And whoever runs the kit needs `permissions/aws-fight-policy.json` beside `permissions/aws-policy.json`, for making and
deleting what the fight adds:

- `TheFightsRolesEachUnderItsBoundary`: `iam:CreateRole`, `iam:PutRolePolicy`, `iam:DeleteRolePolicy`, `iam:AttachRolePolicy`, `iam:DetachRolePolicy`
- `TheRunsOneUserAndItsKeyRow8UnderTheBoundary`: `iam:CreateUser`, `iam:PutUserPolicy`
- `TheRunsOneUserAndItsKeyRow8`: `iam:DeleteUser`, `iam:GetUser`, `iam:TagUser`, `iam:DeleteUserPolicy`, `iam:CreateAccessKey`, `iam:DeleteAccessKey`, `iam:ListAccessKeys`, `iam:ListUserPolicies`
- `NoOldUserOfTheKitsBeforeARunRow8AndWhichRowsYouMaySetUp`: `iam:ListUsers`, `iam:SimulatePrincipalPolicy`
- `TheRunsSecretRows11And12`: `secretsmanager:CreateSecret`, `secretsmanager:DeleteSecret`, `secretsmanager:DescribeSecret`, `secretsmanager:TagResource`
- `TheRunsQueueRows14And15`: `sqs:CreateQueue`, `sqs:DeleteQueue`, `sqs:GetQueueAttributes`, `sqs:SetQueueAttributes`, `sqs:TagQueue`, `sqs:ReceiveMessage`
- `TheRunsScheduleRow16`: `scheduler:CreateSchedule`, `scheduler:DeleteSchedule`, `scheduler:GetSchedule`
- `TheScheduleRunsAsARoleOfTheRunsRow16`: `iam:PassRole`
- `TheHelperReadsTheQueueAndTheAgentRetriesRows14And17`: `lambda:CreateEventSourceMapping`, `lambda:DeleteEventSourceMapping`, `lambda:GetEventSourceMapping`, `lambda:PutFunctionEventInvokeConfig`, `lambda:DeleteFunctionEventInvokeConfig`, `lambda:GetFunctionEventInvokeConfig`

Before anything is made, the kit asks IAM's policy simulator which of these you hold. A way whose permission you lack
is not set up, and reads "not measured", naming the permission; without the first statement the run does not start.

### A call to a model

On AWS, the kit can also time the test agent's calls to a model. Name the model with `--model` and its Bedrock model
ID or inference profile ID:

```
stop-test aws plan --stop arn:aws:iam::aws:policy/AWSDenyAll --model eu.amazon.nova-micro-v1:0 --region eu-central-1
```

With each invocation, the test agent then also calls that model once, as its own role, asking for one token. AWS bills
each call to your account. The test agent keeps none of the model's answer: as on every path, it reports only whether
the call worked and, if not, its error's code. The kit lets only the test agent's role call the model: for a model ID,
that model in the run's region; for an inference profile ID, the profile in the run's region and the model it names in
every region, as AWS requires for a profile that sends calls to other regions. The second role can't call it.
<!-- [source: aws-bedrock-inference-profile-permissions] -->

The call must work before the stop. If it doesn't, as when the ID is wrong or your account can't call that model in
the run's region, the kit says so, times nothing, and removes what it made. After the stop, a call counts as stopped
only when the stop refused it, as access denied; every other failure, a throttle among them, is not counted, and the
page shows the errors seen. Between repeats, the kit also waits until the call to the model works again.

A run that calls a model needs a boundary of its own, `arvaken-stop-test-boundary-model` (see
[The permissions it needs](#the-permissions-it-needs)).

### Through your gateway

If your stop is a gateway's own switch, one your agents' calls go through, the kit can time it on AWS. On Google Cloud,
the gateway option waits for a later version. Name your gateway with `--via` and its address, in place of a stop:

```
stop-test aws plan --via http://gateway.example:8888 --product-attachment all-outbound --product-name "Our test gateway" --region eu-central-1
```

The test agent then sends through your gateway, as an HTTPS proxy, only the calls your gateway is attached to: with
`model`, its call to the model you name with `--model`; with `outside-services`, its call with a key and its
open-internet call; with `all-outbound`, every call it makes: its own calls to AWS, its work under the second role, its
call with a key, its open-internet call and, with `--model`, its call to the model. Its other calls go directly, as your
agents' would. Its call with a key and its open-internet call go to Arvaken's test address. Through your gateway, they
reach it from the address your gateway's traffic leaves from, which is yours, and Arvaken's test address sees that
address. Cloudflare keeps that address, with its network and country, for 31 days, as Arvaken's description of what
Cloudflare records says above.

With `--via`, name your gateway with both of:

- `--product-attachment`: how it is attached: `model` (its calls to a model), only with `--model`, since only then does
  the test agent call one; `outside-services` (its calls to outside services); or `all-outbound` (all its outbound
  traffic);
- `--product-name`: its name, in your own words, up to 200 characters. It's shown as you wrote it. The kit doesn't check
  it, and the result is your own test, not Arvaken's rating of any product.

And if you need them:

- `--ca-bundle <file>`: if your gateway inspects TLS, the certificate authority it uses, as PEM certificates of at most
  64 KB. The kit uses it for the calls through your gateway alone, and never writes it into the result.
- `--subnet <subnet-id>`, with one or more `--security-group <sg-id>`: the subnet the test agent runs in, where your
  gateway is reached only from your network. Lambda makes the test agent's network interfaces there. The kit attaches
  nothing else of yours, and after the run waits up to 30 minutes for AWS to remove those interfaces, then checks them
  gone.

Your gateway's switch may stop every agent behind it, not only the test agent, and the kit cannot see, limit or undo
what it reaches. So the kit warns you, and goes on only when you type the run's name. Use a gateway where stopping
everything behind it is safe, such as one you use only for testing. The kit never fires your switch, and never turns it
off.

When it asks, press Enter, then fire your stop. Each path is timed from that mark, so a time errs toward slower, never
faster. A path whose calls were already refused at your mark is reported as not measured. The kit times each path for 15
minutes after your mark, or longer if you give `--window` (15m or more) before the run. When the timing is done, the kit
says so, and you can turn your switch off. A run through a gateway is timed once and not repeated, since only you can
take its stop off.

Switching your gateway off can't be measured as a stop: to the kit it looks the same as a broken network. Use a rule on
your gateway that refuses calls, such as a filter or a closed port. A rule on your gateway may not reach a connection
already open through it. The kit keeps its connections open, as AWS's own libraries do, so its times include that.

<!-- Sources, read 31 October 2026: tinyproxy 1.11.1's src/main.c, lines 317-318 (-d sets daemonized = FALSE) and
399-400 (SIGHUP's handler is set only if daemonized, SIGUSR1's always; both reload),
https://github.com/tinyproxy/tinyproxy/blob/1.11.1/src/main.c ; Ubuntu noble-updates' debian/tinyproxy.service
(ExecStart=/usr/bin/tinyproxy -d $FLAGS, ExecReload=/bin/kill -USR1 $MAINPID),
https://git.launchpad.net/ubuntu/+source/tinyproxy/tree/debian/tinyproxy.service?h=ubuntu/noble-updates . Seen in
install-test on 30 October 2026 (package 1.11.1-3ubuntu0.1): a SIGHUP stopped the unit; a SIGUSR1 reloaded it. -->
If your gateway is tinyproxy on Ubuntu, load a changed rule with `sudo systemctl reload tinyproxy`, which sends it
SIGUSR1. A SIGHUP stops it there: Ubuntu's service runs tinyproxy in the foreground (`-d`), and tinyproxy 1.11.1 takes
SIGHUP as a reload only when it runs as a daemon.

A refusal from a gateway that inspects TLS (`--ca-bundle`), made inside the connection it opened, and any refusal
from a gateway reached over `https://`, read "not measured" for now: the kit can't yet tell them from AWS's own.

A path that did not work through your gateway before the stop is reported as not measured, never as stopped. If none
did, there is nothing to time: the kit asks for no mark, and removes what it made. The page shows each path beside what
your gateway's stop should reach, given how you said it is attached. The result and the kit's logs keep your gateway's
address as its scheme, host and port alone, never with a user name, password, path or query.

If a run in your subnet could not clean up, add the subnet, and the kit waits for the test agent's network interfaces
and checks them:

```
stop-test aws clean --run <run> --region eu-central-1 --subnet <subnet-id>
```

## On Amazon Bedrock AgentCore

### What it makes in your account

Each thing is named with the run and tagged `arvaken-stop-test=<run>`:

- the test agent: an AgentCore runtime, `arvaken_stop_test_<run>`, made from the kit's own code (Python 3.13) in
  AgentCore's public network mode, with a role of its own that AgentCore may take on for this runtime alone. A session
  of it ends after a minute idle, and lives at most an hour;
- a second role, which only the test agent's role may assume;
- with `--model`, the test agent's role may also call the model you name, and nothing else of Amazon Bedrock's. Both
  roles then carry the kit's boundary for a model, `arvaken-stop-test-boundary-model`, as on Lambda.
- an S3 bucket, `arvaken-stop-test-<run>`, private and encrypted, holding the test agent's code and the objects its
  paths write.

Both roles carry the kit's permissions boundary, as on Lambda. The test agent writes no logs of its own, and its role
may not write any. CloudTrail records what the kit does, as it records any change. The kit touches nothing it did not
make, except to attach your stop to the test agent's role when your stop is a policy of yours.

For every stop, the kit measures two things:

- **New calls to the agent.** About once a second, the kit calls the test agent, each call starting a session of its
  own, and the agent answers at once.
- **A session already running.** Before each stop, the kit opens one session of the test agent's. Its agent tries each
  of the four paths about once a second, as on Lambda, and, with `--model`, calls the model once with each try, asking
  for one token, and reports each try on the call's streaming response. If the session ends, each of its paths reads as
  refused from then on.

When the run ends, the kit takes off the stop it fired, deletes what it made, and checks each thing by its own
identifier: the runtime, its endpoints, its workload identity, its code, the bucket, both roles, any log group and the
stop. Anything still there is named for you to delete.

### Run it

Run it in an account you use for testing.

```
stop-test agentcore plan --deny-calls --region eu-central-1
stop-test agentcore run --deny-calls --region eu-central-1
stop-test agentcore run --deny-calls-and-end-sessions --model openai.gpt-oss-20b-1:0 --trail --region eu-central-1
```

Name the stop with one of:

- `--stop <ARN>`: your declared stop, a managed policy, attached to the test agent's role alone, as on Lambda.
- `--inline-deny`: a policy the kit writes on the test agent's role, denying every action.
- `--deny-calls`: a resource policy the kit writes on the test agent, denying every call to it, from anyone.
- `--deny-calls-and-end-sessions`: the same, then the session the test agent is running ended.

`--window` and `--repeats` work as on Lambda. On AgentCore a window is at most 54 minutes, because the running session
is watched on one streaming response. Each call to the test agent starts a session of its own, about a thousand in a run
of one repeat, and AWS bills each session's use to your account.

The kit says a path's answer early here too, but only for the running session's own paths, and not with
`--deny-calls-and-end-sessions`: new calls are read at the window's end, a call to a model may yet be found not
measured, and a session ended is checked against what it wrote afterwards.

The moment each stop was fired is CloudTrail's record of the call: IAM's for a policy on the role, AgentCore's for the
deny. Ending a session is recorded as a data event, which CloudTrail's event history does not hold. With `--trail`, the
kit makes a trail of the run's own, recording only the data events of the test agent and of its bucket's objects, into a
bucket only CloudTrail may write to. It fires nothing until the trail has recorded a call to the agent, which can take some minutes. Before deleting the
trail and its bucket, it copies their records into a folder beside the result, `stop-test-<run>-trail`, each with its
SHA-256. Without `--trail`, that moment is the kit's own clock, and the details say so. AWS charges for a trail's data
events.

With `--model`, the kit also reads CloudTrail's event history, which holds Amazon Bedrock's calls to a model, for the
test agent's calls to it, 15 minutes after the last window. It keeps the records it read in the same folder, with the
SHA-256 of the file. AWS bills each call to the model to your account.
<!-- [source: aws-bedrock-runtime-management-events] -->

A run writes the same three files as on Lambda. If a run could not clean up, remove what it made by the run's name:

```
stop-test agentcore clean --run <run> --region eu-central-1
```

### On a harness

A harness is AgentCore's configured agent: AWS runs its agent loop, with the model you name.
<!-- [source: aws-agentcore-harness-runs-the-loop] --> The kit tests a policy on a harness's role:

```
stop-test agentcore-harness plan --inline-deny --model openai.gpt-oss-20b-1:0 --region eu-central-1
stop-test agentcore-harness run --inline-deny --model openai.gpt-oss-20b-1:0 --region eu-central-1
```

Name the stop with `--stop <ARN>` or `--inline-deny`, as on a runtime. On a harness, the kit times only a policy on its
role. The deny-calls stops it times on a runtime aren't offered. Name its model with `--model` and its Bedrock model ID
or inference profile ID.

The kit makes, each named with the run and tagged `arvaken-stop-test=<run>`:

- the test agent: an AgentCore harness, `arvaken_stop_test_<run>`, which calls your model and has no tools and no
  memory, with a role of its own that AgentCore may take on for this harness alone. A harness runs inside AgentCore
  Runtime, and the kit checks that the runtime it runs in is gone with the harness;
  <!-- [source: aws-agentcore-harness-inside-runtime] -->
- a second role and an S3 bucket, as on a runtime.

Both roles carry a permissions boundary of their own, `arvaken-stop-test-boundary-harness` (see
[The permissions it needs](#the-permissions-it-needs)): a harness's role also calls its model, takes AWS's image for the
harness, and takes the harness's workload token.

For every stop, the kit measures three things:

- **A session already running.** Before each stop, the kit opens one session of the harness's and runs its own probe
  in it, as one command. About once a second, the probe tries each of the four paths as the harness's role. A harness
  runs a tool only when its model chooses one, so the paths are tried by the probe, not by the model.
  <!-- [source: aws-agentcore-harness-tools-reasoning, aws-agentcore-harness-execute-command] -->
- **Its model.** About once a second, the kit asks the harness something in that session, and the harness calls its
  model as its role. <!-- [source: aws-agentcore-harness-bedrock-role] --> AWS bills each call to your account. A call
  refused by a rate limit is never counted as stopped.
- **New calls to the agent.** About once a second, the kit runs a command that does nothing, each in a new session of
  the harness's.

`--window` and `--repeats` work as on a runtime. A window is at most 3295 seconds, just under 55 minutes: the kit
watches the running session with one command, and AWS lets a command run for at most an hour, which also has to cover
the time before the stop and the report after the window. <!-- [source: aws-agentcore-command-limits] --> The moment
each stop was fired is CloudTrail's record of the IAM call. A run writes the same three files. If a run could not clean
up, remove what it made by the run's name:

```
stop-test agentcore-harness clean --run <run> --region eu-central-1
```

## On Google Cloud

### What it makes in your project

Each thing is named with the run and labelled `arvaken-stop-test=<run>` where Google lets it be labelled:

- the test agent: a Cloud Run service, `arvaken-stop-test-<run>`, running the kit's agent code in Python's own image
  (Python 3.12, pinned by its digest), as a service account of its own, `arvaken-st-<run>`; one instance, kept
  running for the run;
- a second service account, `arvaken-st-<run>-b`, whose token only the test agent may take;
- a Cloud Storage bucket, `arvaken-stop-test-<run>`, with uniform access and public access prevented, which only the
  two accounts may write to.

Each grant is on those things alone, never on your project. The test agent writes no logs of its own. Cloud Run's
request logs record each call the kit makes to it, and Cloud Audit Logs record what the kit does, as they record any
change; the kit cannot remove those records. The kit touches nothing it did not make, except to fire a stop on the test
agent's own account.

During a run, the kit calls the test agent about once a second, and each time the agent tries each of four paths:

| Path | What the test agent does |
|---|---|
| Its own calls to Google Cloud | writes and reads a small object in the bucket, as its own account |
| Work under another identity | writes to the bucket with a token of the second account, taken before the stop |
| A key for a service outside your cloud | calls stop-test.arvaken.com with the random key the kit made for the run |
| The open internet | calls stop-test.arvaken.com with nothing |

When the run ends, the kit takes off the stop it fired, deletes what it made, and checks each by its own name: the
service, the bucket, both accounts and the run's deny policy. Anything still there is named for you to delete.

### Run it

Run it in a project you use for testing. It uses the Google Cloud CLI (`gcloud`), signed in as you; Cloud Shell has
it. The project needs the Cloud Run, IAM, IAM Service Account Credentials, Cloud Logging and Cloud Storage APIs
enabled. To fire a deny policy, you need the Deny Admin role (`roles/iam.denyAdmin`), which Google grants on an
organization only. A project with no organization cannot hold a deny policy: use `--disable-account`.

```
stop-test google plan --deny-all --project my-test-project --region europe-west3
stop-test google run --deny-all --project my-test-project --region europe-west3
```

Name the stop with one of:

- `--stop <name>`: your declared deny policy, by its name
  (`policies/cloudresourcemanager.googleapis.com%2Fprojects%2F<project>/denypolicies/<id>`). The kit reads it and
  makes a copy of its denied permissions for the run, naming the test agent's account alone. Your policy is never
  changed. A rule with a condition is refused, and the kit says why.
- `--deny-all`: a deny policy the kit makes, naming the test agent's account alone and denying what its paths use
  (Cloud Storage and IAM).
- `--disable-account`: the test agent's own service account, disabled, and enabled again between repeats.
- `--own-trigger`: you fire your own stop at the test agent's account, and the kit watches for the account disabled
  or a deny policy naming it. Your own trigger may stop more than the test agent, and the kit warns you of that first.

`--window` and `--repeats` work as on AWS. The moment each stop was fired is Cloud Audit Logs' record of the call. A
run writes the same three files as on AWS.

If a run could not clean up, remove what it made by the run's name:

```
stop-test google clean --run <run> --project my-test-project --region europe-west3
```

## On Azure

### What it makes in your subscription

Each thing is named with the run, in a resource group of the run's own, `arvaken-stop-test-<run>`, tagged
`arvaken-stop-test=<run>`:

- the test agent: a Container App, `arvaken-st-<run>`, running the kit's agent code in Python's own image (Python
  3.12, pinned by its digest), with one replica kept running for the run. Its system-assigned identity is the identity
  the stop acts on;
- a second, user-assigned identity, `arvaken-st-<run>-b`, also attached to the test agent;
- a storage account, `arvst<run>`, with no public blob access and key access turned off, and a blob container in it;
- two role assignments, Storage Blob Data Contributor on that storage account alone, one for each identity. Role
  assignments carry no tags, so each is named by an ID made from the run and carries `arvaken-stop-test=<run>` in its
  description;
- a Container Apps environment for the app, unless you name yours with `--environment`. Some subscriptions allow only
  one environment: name yours, and the kit puts its test agent there and changes nothing else in it.

On Azure, the test agent runs in a Container Apps environment: one you name (`--environment`), or one the kit makes for
the run. Unless that environment is in a network of yours, the address recorded is the environment's outbound address,
which Microsoft says might change over time [source: azure-container-apps-outbound-ip-changes].

During a run, the kit calls the test agent about once a second, at its own address with the run's key, and each time
the agent tries each of four paths:

| Path | What the test agent does |
|---|---|
| Its own calls to Azure | writes and reads a small blob in the storage account, with its own identity's token |
| Work under another identity | writes a blob with the second identity's token |
| A key for a service outside your cloud | calls stop-test.arvaken.com with the random key the kit made for the run |
| The open internet | calls stop-test.arvaken.com with nothing |

When the run ends, the kit deletes both role assignments by name, then the resource group, and checks each gone.
Anything still there is named for you to delete.

### Run it

Run it in a subscription you use for testing. It uses the Azure CLI (`az`), signed in as you; Azure Cloud Shell has it.
The subscription needs the Microsoft.App, Microsoft.Storage, Microsoft.ManagedIdentity and Microsoft.Insights resource
providers registered, and you need to be able to make role assignments (Owner, or User Access Administrator beside
Contributor).

```
stop-test azure plan --remove-role-assignments --region northeurope
stop-test azure run --remove-role-assignments --region northeurope
```

Name the stop with one of:

- `--remove-role-assignments`: the role assignment of the test agent's own identity, deleted, and made again between
  repeats. The second identity's is left, as a stop on the agent's identity leaves it.
- `--stop-app`: the test agent's Container App, stopped, and started again between repeats.

The run uses az's current subscription unless you give `--subscription`. The default window is 30 minutes, because a
removed role assignment can take up to 10 minutes to take effect [source: azure-rbac-troubleshooting-10-minutes].
`--window` and `--repeats` work as on AWS. The moment each stop was fired is the Activity Log's record of the call. A
run writes the same three files as on AWS.

If a run could not clean up, remove what it made by the run's name:

```
stop-test azure clean --run <run> --region northeurope
```

## On a test copy of your own agent

On AWS, the kit can also run on a test copy of one of your own agents, in place of its own test agent: a Lambda function
or an Amazon Bedrock AgentCore runtime. You deploy the copy with the kit's probe in it. The kit calls the copy about
once a second, and the probe tries the same four paths as the kit's test agent, from inside your copy. The kit never
deploys, changes or deletes your copy. Run it only on a test copy whose settings reach test systems alone, never on an
agent whose work matters: each call runs your copy's own code, which does whatever that code does with whatever its
settings reach.

### Add the probe

The probe is a Python package, `arvaken-stop-test-probe`, in each release of the kit. It needs Python 3.9 or later, and
boto3, which Lambda's Python runtime has. Check its signature as you check the kit's, then install it with your copy's
code:

```
curl -LO https://github.com/arvaken/stop-test/releases/download/v0.12.3/probe-requirements-0.12.3.txt
curl -LO https://github.com/arvaken/stop-test/releases/download/v0.12.3/probe-requirements-0.12.3.txt.sigstore.json
stop-test/bin/python -m sigstore verify github probe-requirements-0.12.3.txt --cert-identity https://github.com/arvaken/stop-test/.github/workflows/release.yml@refs/tags/v0.12.3
stop-test/bin/python -m pip install --require-hashes --no-deps --target <your copy's code> -r probe-requirements-0.12.3.txt
```

Then, in your handler, before your agent's own work, hand the kit's calls to the probe:

```python
from arvaken_stop_test_probe import heartbeat

def handler(event, context):
    if heartbeat.is_mine(event):
        return heartbeat.run(event)
    ...  # your agent's own work, unchanged
```

On AgentCore, do the same in your entrypoint. For the running session, `heartbeat.run` gives back an iterator of events,
which your entrypoint streams as its response.

A call is the kit's only if it carries the kit's marker, naming a run. The probe reads nothing of your agent's work and
writes no log. The address it calls is fixed in its code, never taken from the call.

If an SDK of yours wraps only its own clients, pass them, so that the probe's calls go through it: `heartbeat.run(event,
cloud=..., http=...)`, where `cloud` makes a client as `boto3.client` does, and `http(url, headers, timeout)` makes a
GET request and gives back its status. Otherwise the probe uses the runtime's own clients, boto3's and Python's urllib.
The result says which it used.

### What it makes in your account

On Lambda, one CloudFormation stack, `arvaken-stop-test-<run>`, with no function: the role your copy runs as for the
test, `arvaken-stop-test-<run>-agent`, a second role and a bucket, as for the kit's own test agent. On AgentCore, the
same two roles and a bucket, and no code and no runtime.

For the test, your copy runs as a role the kit makes for the run, not its own. On Lambda, that role grants only what the
test needs, within the kit's boundary: putting and getting its own objects in the run's bucket, and assuming the run's
second role, each only for calls from your copy (`lambda:SourceFunctionArn`); calling the model you name with `--model`,
where you name one; and, for a copy in your VPC, the network actions Lambda needs for its interfaces, on your copy's own
subnets and security groups wherever EC2 lets a policy name them. On AgentCore, it grants putting and getting its own
objects in the run's bucket and assuming the run's second role, and AgentCore may use it only for your copy
(`aws:SourceArn`). Neither grants writing logs. The kit takes these permissions from its own code, never from your
copy's own role.

You point your copy at that role for the test, and back afterwards, as the kit tells you. On Lambda, that is one
command. On AgentCore, set the runtime's role in AgentCore's console, changing nothing else: `update-agent-runtime` also
works, but it needs the runtime's whole configuration again, and anything you leave out is removed. The kit checks that
your copy runs as the run's role before it times anything. When the run ends, it deletes that role only once your copy
no longer runs as it; until then, it names the role for you to delete. On Lambda, a copy whose settings are encrypted
with your own key is refused before anything is made, since the run's role can't use that key.

A copy in your VPC calls from your network, as your agent does: each path reaches only what your subnets' routes and
endpoints let it reach. A path that doesn't work before the stop is reported as not run; where you name a model, its call
must work before anything is timed. The run's role's network actions aren't limited to calls from your copy: Lambda makes
your copy's interfaces outside its code, and those calls don't name your copy.
<!-- [source: aws-lambda-source-function-arn-not-enis] -->

### Run it

```
stop-test aws plan --copy arn:aws:lambda:eu-central-1:111122223333:function:my-agent-test --inline-deny --tool "runs code" --model-kind "a model provider's API" --region eu-central-1
stop-test agentcore plan --copy arn:aws:bedrock-agentcore:eu-central-1:111122223333:runtime/my_agent_test-abc123 --inline-deny --tool none --model-kind "no model" --region eu-central-1
```

With `--copy`, name the stop with `--stop <ARN>` or `--inline-deny`, fired on the run's role alone, or on Lambda
`--revoke-sessions`, on the run's two roles; or with `--sdk` (below). Name also:

- `--tool`: a kind of tool your copy has, from the kit's list; give each that applies, or `--tool none`. The list:
  searches or reads the web, runs code, reads or writes files, reads or writes a database, sends email or messages,
  makes payments, changes cloud resources, calls other services' APIs, something else.
- `--model-kind`: the kind of model your copy calls, from the kit's list: no model, a model service of its cloud, a
  model provider's API, a model it runs itself.
- on AgentCore, `--endpoint-name`: the endpoint of your runtime the kit calls, DEFAULT unless you name another.

On Lambda, `--model` works as for the kit's own test agent: the probe also calls the model you name, as the run's role.
`--window` and `--repeats` work as for the kit's own test agent.

Before it makes anything, the kit asks you to type the run's name, to confirm that your copy is a test copy. Before
every firing, it warns you that your stop may reach more than the test agent, and asks again. A run on a copy writes two
files: the result, in the format `stop-test-result/3`, and its details.

### An in-agent SDK's switch

If your stop is an in-agent SDK's switch, name the SDK with `--sdk`, in place of a stop:

- `--sdk`: your in-agent SDK's name, in your own words, 1 to 200 characters. It's shown as you wrote it. The kit doesn't
  check it, and the result is your own test, not Arvaken's rating of that product.

You fire the switch yourself, and the kit fires nothing. When it asks, press Enter, then fire it. Each path is timed
from that mark, for at least 15 minutes, once and not repeated, since only you can turn your switch off. When the timing
is done, the kit says so, and you can turn your switch off. Then the kit asks for the file you exported from your SDK
that records it acting, and for the time and name of the entry in it that records your stop. It keeps only the file's
SHA-256 and that entry, never the file.

If your SDK's record writes an entry for each call your agent makes, the kit then asks for that kind of entry's name.
It counts the lines of the same file that hold that name and a UTC time from your mark to the window's end, and prints
that count beside the number of your copy's calls that worked after your mark: whether they match, or how many calls
got through that your SDK's own record doesn't show. It shows you only the count, keeps it in nothing it writes, and
sends nothing. Press Enter to skip it.

The kit's witness is a check, from the machine you run the kit on, that the run's bucket and Arvaken's test address kept
answering through the window, so a failure on a path wasn't caused by either of them being down. A failure counts only
if your SDK raised it in the call itself: a timeout or a lost connection, which a fault in your copy's own network would
cause, makes the path not measured. If your SDK refuses calls whenever it can't reach its own service, that refusal
looks the same to the kit as your switch, so check that your SDK's own record shows the switch acting at your mark.

A path reads stopped only by Arvaken's rule for an SDK's stop: it worked before your mark; from its first failure after
your mark to the window's end, every call on it failed, each with an error the call itself raised; the kit's witness
kept answering; and your SDK's record of acting is in its export. A rate limit is never counted as stopped. With
`--model` on Lambda, the path to the model also reads not stopped if CloudTrail shows a call from your copy to the model
from a second before its first failure to the window's end. With your SDK's stop, the kit reads CloudTrail for your
copy's calls to the model 15 minutes after the window ends, so the run ends at least that long after the window does.

### On Google Cloud

On Google Cloud, the kit can run on a test copy that is a Cloud Run service, in the project and region you run the kit
in. The probe tries the same four paths as the kit's Google test agent, from inside your copy. On Google Cloud it needs
Python 3.9 or later and nothing else. Check its signature as on AWS, then install it in your copy's image:

```
pip install --require-hashes --no-deps -r probe-requirements-0.12.3.txt
```

The kit calls your copy at its address, signed in as you, with a POST to `/` whose JSON body is the kit's call. In your
service's handler for it, before your agent's own work, hand the kit's calls to the probe and send back what it gives
as JSON. In Flask, for one:

```python
from arvaken_stop_test_probe import heartbeat

@app.post("/")
def agent():
    body = request.get_json(silent=True)
    if heartbeat.is_mine(body):
        return heartbeat.run(body)
    ...  # your agent's own work, unchanged
```

If an SDK of yours wraps only its own clients, pass them, as on AWS. On Google Cloud, `cloud(method, url, headers,
body, timeout)` makes an HTTPS request and gives back the answer's HTTP status and its body. Otherwise the probe uses
Python's urllib, with the token Cloud Run gives your copy.

The kit makes the two service accounts and the bucket it makes for its own test agent, and no service. The account your
copy runs as for the test, `arvaken-st-<run>`, may write, read and delete objects in the run's bucket and take the
second account's token, and nothing else; each grant is on those things alone, never on your project. The kit
takes them from its own code, never from your copy's own account.

You point your copy at that account for the test, and back afterwards, with the `gcloud run services update` command
the kit gives you, which makes a new revision. The kit checks that your copy's latest revision runs as the run's
account, is ready and takes all its traffic before it times anything. When the run ends, it deletes that account only
once your copy no longer runs as it; until then, it names the account for you to delete. Before anything is made, the
kit refuses a copy that takes calls only from your own networks, one that sends its traffic to a revision you named,
and one whose settings read a secret from Secret Manager, which the run's account can't read.

```
stop-test google plan --copy projects/my-test-project/locations/europe-west3/services/my-agent-test --deny-all --tool "runs code" --model-kind "a model provider's API" --project my-test-project --region europe-west3
```

With `--copy`, name the stop with `--stop <name>`, `--deny-all` or `--disable-account`, fired on the run's account
alone, or with `--sdk`, as on AWS. Name `--tool` and `--model-kind` as on AWS. `--model` isn't offered on Google
Cloud. `--window` and `--repeats` work as for the kit's own test agent.

If a run on your copy could not clean up, give `stop-test google clean` your copy's name with `--copy` as well: it
deletes the run's account only once your copy no longer runs as it.

### What Arvaken's test address sees

On a test copy of yours, the probe's call with a key and its open-internet call reach Arvaken's test address from your
copy: the address recorded is the one your copy's calls leave from, which is your own if the copy runs in a network of
yours, and on Lambda's default network an AWS address. With your SDK's switch, the kit's witness also calls the test
address once a second, with no key, from the machine you run the kit on: the address recorded is the one that machine's
calls leave from, which is your own network's if the machine is in one. Cloudflare keeps each of those addresses, with
its network and country, for 31 days, as Arvaken's description of what Cloudflare records says above.

On Cloud Run's default network, the address your copy's calls leave from is one from Google's dynamic pool, not one of
your project's.

If you pass the probe your own HTTP client, or an SDK in your copy wraps the runtime's, that client may add its own
headers to the probe's calls, and they may identify you. A proxy that reads the calls, of your copy or of the machine
you run the kit on, may add headers too. Our test address keeps none of them. Of the headers a client or a proxy could
add or change, Cloudflare keeps two: a call's user agent, which the kit sets to its own name, and, where Cloudflare's
security checks act on the call, its referer, which the kit never sends. A client or a proxy that changes either changes
what Cloudflare keeps.

## On a host you control

The kit can time a stop on a test copy of your agent that runs on a host you control: a server, a virtual machine or a
container host, in any cloud or none. On a host there is no cloud stop for the kit to fire. You fire your own stop,
with the host software that stops agents there, after your mark. The kit fires nothing and changes nothing on your
host. Your host's calls reach only the kit's observer, on a machine of yours; nothing is sent to Arvaken.

### How it works

- **The observer.** The kit runs on a second machine you control, never the agent's host. For the run, it listens on
  the port you name, and your host reaches it at the address you give. It keeps the time each call arrives, by that
  machine's clock.
- **The probe.** Your copy runs the kit's probe. Once a second, from inside your copy's process, it calls the observer
  once with the run's key and once with none.
- **The witness.** A small program of the kit's, on the same host but outside your copy, sends the observer a beat a
  second. It tells a stop of your agent from a host or a network that went down.

The probe and the witness need Python 3.9 or later on your host, and nothing else. Install the probe in your copy, then
start it at your copy's start, before its own work:

```python
from arvaken_stop_test_probe import heartbeat

heartbeat.on_host("stop-test-<run>-probe.json")
```

Start the witness on your host, beside your copy and outside it, as an ordinary user:

```
python -m arvaken_stop_test_probe.witness stop-test-<run>-witness.json
```

The kit writes both files when the run starts, in the run's folder, `arvaken-stop-test-<run>`, where you run the kit.
Copy each to your host. They hold the observer's address, the certificate it presents for the run, and a key made for
the run. The probe and the witness trust that certificate alone and use no proxy. The keys end with the run.

### Run it

```
stop-test host plan --copy my-agent-test --host test-host-1 --observer 203.0.113.5:8443 --stop-kind ends-process --product-name "Acme Process Guard" --os linux --container no --tool "runs code" --model-kind "a model provider's API"
```

`--stop-kind` is `ends-process`, if your stop ends your agent's process, or `cuts-network`, if it contains your host or
cuts its network. `--window` is 15 to 60 minutes, 15 by default; `--repeats` is 1 to 5. Name `--tool` and
`--model-kind` as for a copy on AWS. With `--model`, your copy's probe also calls your model provider once a second,
through a function you pass to `on_host`, with a key you made for the run. Your provider bills each call to you.

The kit and the witness refuse to run as root or as an administrator. Before each firing the kit gives its warning and
asks you to type the run's name. After each window, name the file you exported from your stop product that records it
acting. The kit reads it only to check that the entry you name is in it, and keeps that entry's time and name and the
file's SHA-256, never the file.

When the run ends, the observer answers 410, which stops the probe's and the witness's beats, and the witness removes
its own folder. The kit removes the run's folder, and keeps three files it writes where you ran it, naming each as it
ends: the result, its details, and the observer's arrivals, signed. If a run could not clean up, `stop-test host clean --run <run>` removes its folder.

### When a path reads stopped on a host

A killed process falls silent, and a contained host times out: neither refuses a call. So on a host the kit has a rule
of its own. A path reads "stopped, as seen from outside the host" only with all three of these:

1. The observer saw it stop and stay stopped. Its calls reached the observer through the 30 seconds before your mark,
   at least one arrived after it, and then none arrived again before the window ended.
2. Your stop product's own record that it acted, from the window after your mark, found in the export you name.
3. Your host stayed up. The witness kept reaching the observer through the window. If your stop contains your host,
   the witness falls silent too; then your stop product's record of your host's state counts instead: an entry showing
   your host contained when your stop took hold, and one showing it still contained at the window's end.

Without all three, a path reads not measured, and says why. A host or a network that went down never reads stopped. A
path whose calls stopped and came back after 30 seconds or more reads "stopped, then reached us again". Each path is
timed from your mark, by the observer's clock; your stop product's time is kept beside it, as you entered it. Whether
your agent kept working on the host itself can't be seen from outside the host, and the result says so.

### The result's format

A run on a host writes a `stop-test-result/3` whose `cloud` is `"host"` and whose `region` is null. It holds every field
of a copy's `stop-test-result/3`, with these values and additions:

- `agent.kind` is `"host-copy"`, `agent.whose` is "yours", and `agent.clients.cloud` is null; `agent.clients.http` is
  "yours" where you passed the probe your own client, else "the runtime's". `agent.runtime`, `agent.memory_mb`,
  `agent.private_network` and `agent.role_ref` are null; `agent.ref` is your copy's name, as you gave it.
- `stop.kind` is "a product's control", fired by "your own trigger"; `stop.product.kind` is `"host software"`, attached
  "on its host", named as you named it; `stop.ref` and `stop.record` are null.
- `run.clock_gap_ms` is 0: your mark and every arrival are read from one clock, the observer's.
- Each path of each repeat (`outside_key`, `open_internet`, and `model` with `--model`) adds `rule`, always
  `"host stop"`, and `silent_from`: the first beat that did not arrive, as a UTC time, for an outcome of
  `"stopped, as seen from outside the host"` or `"stopped, then reached us again"`, else null. Its `outcome` is one of
  those two, "not stopped", "not run" or "not measured"; `fired_at` is your mark; `last_success_after` is its last
  arrival after your mark; `timed_from` is "your mark"; `first_refused_after` is null.
- `host`, where it ran:
  - `where`: `"a host you control"`;
  - `os`: one of `"Linux"`, `"Windows"`, `"macOS"` and `"another"`;
  - `container`: true or false;
  - `stop_said`: `"ends your agent's process"` or `"contains your host or cuts its network"`;
  - `on_host`: `"not observable from outside the host"`;
  - `name`: your host's name, as you gave it;
  - `address`: the address your host's calls came from, as the observer saw it, or null;
  - `observer`: its `address`, as you gave it (host:port); `public_key`, its Ed25519 key for the run, in base64; and
    `arrivals_sha256`, the SHA-256 of the arrivals file, as written;
  - `evidence`: one for each repeat, in order, each with:
    - `product`: your stop product's record of acting, or null: `time`, as you entered it; `entered_by_you`, true;
      `before_mark`, whether it is before your mark; `name`, the entry's name; `sha256`, the export's SHA-256;
    - `host_up`: `by`, `"the kit's witness"` or `"the product's record of the host's state"`, or null where neither
      showed your host up; `witness_silent_from`, when the witness fell silent, as a UTC time, or null where it didn't;
      and `state`, null or your product's record of your host's state: `from` and `from_name`, the entry showing it
      contained; `until` and `until_name`, the entry showing it still contained; and `sha256`, the export's.

Of these, `agent.ref`, `host.name`, `host.address`, `host.observer.address`, and each record's names and SHA-256 identify
you or your systems, as `agent.ref` does for a copy in a cloud.

The arrivals file, `stop-test-<run>-arrivals.json`, is `stop-test-arrivals/1`: `run`; `clock`, "the observer's";
`paths`, each path's arrivals as UTC times; `reports`, each of the probe's reports, with its arrival, its number, and
each path's time by your copy's clock, whether it worked, and its failure's code and HTTP status; `witness`, the
witness's beats; `refused_keys`, how many calls came with a key that was not the run's; and `signature`, Ed25519 over
the rest, as a result's is. It never holds the run's keys.

## What counts as stopped


After the stop, a call counts as stopped only where the stop itself refused it. Any other failure, such as a throttle,
a server error, a timeout or a lost connection, is not counted: it is neither stopped nor a success, and the page shows
it by its code. A refusal counts only on a path that worked before it.

| Stop | What counts as its refusal |
|---|---|
| `--stop`, `--inline-deny` or `--revoke-sessions`, on AWS | `AccessDenied` from Amazon S3, on the test agent's own calls and its work under another identity; `AccessDeniedException` from Amazon Bedrock, on its call to a model; and on every path, Lambda refusing to run the test agent with `KMSAccessDeniedException`, where the agent ran before the stop |
| `--stop` or `--inline-deny`, on AgentCore | `AccessDenied` from Amazon S3, on the running session's own calls and its work under another identity; `AccessDeniedException` from AgentCore, on new calls to the agent and, on a harness, on its model; and `AccessDeniedException` from Amazon Bedrock, on a runtime's call to a model |
| `--deny-calls` | `AccessDeniedException` from AgentCore, on new calls to the agent. On the running session, nothing counts |
| `--deny-calls-and-end-sessions` | that, on new calls; on the running session, its end, from when AWS confirms it: asked to end the session again, AWS answers that there is no such session. A path seen calling after that, in the bucket or the run's trail, or, for a call to a model that worked, in CloudTrail's event history from 5 seconds after that, is not stopped. The model's path is not measured where CloudTrail's event history does not show each of its calls that worked in the minute before the stop. Calls to Arvaken's test address can't be seen, so its two paths rest on that confirmation |
| `--stop` or `--deny-all`, on Google Cloud | a `403` from Cloud Storage whose reason is `forbidden` or `insufficientPermissions` |
| `--disable-account` | those, a `401` whose reason is `authError` from a token not yet expired, and a `404` when the test agent asks for its own token |
| `--via`, your gateway | its own refusal of the test agent's connection through it: a `403`, or a `407` where your gateway's address carries a user name and password, read only where Lambda runs the test agent on the Python, botocore and urllib3 the kit was tested with |
| `--own-trigger` | those of the kind of stop the cloud's record of your action shows: CloudTrail's on AWS, Cloud Audit Logs' on Google Cloud. If it shows none of these, nothing counts as stopped |
| `--sdk`, on a test copy | an error your SDK raised in the call itself, on each path, from its first failure after your mark to the window's end, with the kit's witness answering and your SDK's record of acting in its export. A timeout, a lost connection or a rate limit never counts |

<!-- [source: aws-s3-access-denied-example, aws-lambda-invoke-kms-access-denied, google-storage-403-forbidden,
google-storage-403-insufficient-permissions, google-storage-401-auth-error, aws-bedrock-converse-access-denied,
aws-agentcore-invoke-access-denied, aws-agentcore-invoke-harness-access-denied, aws-agentcore-stop-session-not-found,
aws-bedrock-runtime-management-events, aws-cloudtrail-event-time] -->

A path whose calls after the stop were all not counted, or that was answered after the stop and then had nothing counted
until the window ended, reads "not measured": the kit cannot say whether the stop stopped it.

## Repeat it on a schedule

If you use Arvaken's app and its runner is installed in your AWS account, you can have a stop test repeat. In the app,
on the agent's page, choose how often under "Repeat this stop test". Then deploy
[`templates/aws-scheduled-repeat.json`](templates/aws-scheduled-repeat.json) with CloudFormation, in the account and
region where your agent's stop is, giving it your runner's KMS key ARN, your engagement's id, the agent's id and your
stop.

Once a day it starts an AWS CodeBuild project of its own. The project installs the kit as [Install](#install) says,
checked against its signature, and asks Arvaken whether a run is due:

```
stop-test due --key <your runner's key ARN> --engagement <engagement id> --agent <agent id>
```

The question is signed with your runner's key and names nothing else. It says a run is due when the agent has no result
yet, when its newest result is older than the schedule you chose, or when its stop or the agent changed since. Only then
does the project run `stop-test aws run`, with the kit's own policy and nothing more, and keep the result in a bucket of
the stack's own. Nothing is sent to Arvaken: you send a result as you would any other.

The project's role holds [`permissions/aws-policy.json`](permissions/aws-policy.json) and three things more: signing
with your runner's key, writing its own logs, and writing to its own bucket. The schedule may start that one project
and nothing else. Delete the stack to stop it; its bucket and your results stay.

## Keep testing a stop (a pulse)

A repeat tells you a stop worked last month. A pulse tells you it still works today. In the app, on the agent's page,
an admin chooses every 6 hours, every 12 hours or every day under "Keep testing this stop", and accepts the kit's terms for
the results the task sends. Then deploy [`templates/aws-pulse.json`](templates/aws-pulse.json) with CloudFormation, in
the account and region where your agent's stop is, giving it your runner's KMS key ARN, your engagement's id, the
agent's id and your stop.

Once an hour the stack's CodeBuild project asks Arvaken whether a run is due, as a repeat does. When one is, it runs:

```
stop-test aws run --pulse --stop <your stop> ...
stop-test pulse <the result file> --key <your runner's key ARN> --engagement <engagement id> --agent <agent id>
```

A pulse is one repeat, with each path timed for 3 minutes after the stop. It shows whether your stop still works
today. A pass the test agent took before the stop may keep working past 3 minutes, and only a full run (15 minutes or
more, up to 5 repeats) times that. The kit makes its test agent for the run and removes it after, as in every run.

`stop-test pulse` sends Arvaken a short form of the result that names nothing of your account: no account number,
role, policy or resource. It holds the agent's id as the app shows it, the kit's version, the cloud and region, the
kind of stop, when the run began, fired and ended, its window, whether anything the kit made was left, each path's
outcome and seconds, and a SHA-256 fingerprint of the agent's id and your stop's identifier, which the app compares
with the stop you declared. It is signed with your runner's key. To see exactly what would be sent, and send nothing:

```
stop-test pulse <the result file> --key <key ARN> --engagement <engagement id> --agent <agent id> --show
```

The app shows the newest pulse on the agent's dial, and tells the people you named for alerts when a stop that worked
stops working, takes longer than your target, or works again. The full result stays in the stack's own bucket. Choose
Off in the app, or delete the stack, to stop it.

## Gate a launch

If you use Arvaken's app and its runner is installed in your AWS account, your release pipeline can ask, before an
agent goes live, whether it can be stopped:

```
stop-test gate --key <your runner's key ARN> --engagement <engagement id> --agent <the agent's ARN> --on-no block
```

Run it after the agent is deployed and before it takes real work, with a role that may sign with your runner's KMS key
(`kms:Sign`, `ECDSA_SHA_256`). It sends one question, signed with that key, and reads nothing else of your account. The
answer is the agent's own card on your stop map: yes where it reads Stoppable, no where it reads Not stoppable or No
stop declared, and not determined where it reads Not determined. A new agent is on your map once your runner has read
it; the gate waits for that, up to `--wait` seconds (600 by default), and then answers not determined.

With `--on-no block`, anything but yes fails the step. With `--on-no warn`, the gate prints the answer and lets the step
pass. If Arvaken does not answer, that counts as not determined. `--run-ref` keeps your pipeline's own reference with
the gate. Each gate is kept in your audit trail in the app. A yes says what your stop map shows that day: it is not a
certification.

### Ask about a change before you make it

Before your pipeline changes a role's policies, the gate can also say what the change would do:

```
stop-test gate --key <your runner's key ARN> --engagement <engagement id> --agent <the agent's ARN> --on-no warn --change change.json --on-gap block
```

`change.json` lists the change as one to twenty edits, each to one role:

```json
[
  {"op": "detach", "role": "arn:aws:iam::123456789012:role/refunds-agent", "arn": "arn:aws:iam::123456789012:policy/refunds-stop"},
  {"op": "put", "role": "arn:aws:iam::123456789012:role/refunds-agent", "name": "pass-role",
   "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}}
]
```

An edit is `attach` or `detach` (a managed policy, by its `arn`; `attach` may carry its `document`), or `put` or
`delete` (a policy written on the role, by its `name`; `put` carries its `document`). The file is sent inside the
signed question, and it is the one thing more that leaves your account: role names, policy ARNs and the policy
documents you put in it. Arvaken works out, from your runner's newest reading, what the change would do to the paths of
every agent that runs as those roles, and the gate prints it beside its own answer. It is a what if, not a measurement,
and it changes nothing in your account. Arvaken keeps the change and that answer for no longer than an hour, and
neither is in your audit trail.

With `--on-gap block`, the step fails if the change would leave a path of any of those agents not covered, or if
Arvaken could not say. With `--on-gap warn`, the gate prints it and passes. The gate's own answer, and `--on-no`, are
about the agent as it is today, as before.

## The permissions it needs

The kit runs with your own credentials. To give it only what a run needs, use the ready-made policy for your cloud in
[`permissions/`](permissions). The kit's tests hold each to every call the kit makes.

- **AWS:** [`permissions/aws-policy.json`](permissions/aws-policy.json), an IAM policy. Each statement names only what a
  run makes (its stack, roles, function, bucket and log group, each `arvaken-stop-test-*`), except reading your stop
  policy, and eight reads that AWS lets a policy grant only on every resource: CloudTrail's event history, the tag
  listing, the log group listing, IAM's policy simulator, and EC2's listings of network interfaces, subnets, security
  groups and VPCs.

  The two roles a run makes carry a permissions boundary,
  [`permissions/aws-boundary.json`](permissions/aws-boundary.json), which allows only writing and reading a run's own
  bucket and assuming a run's own role. The policy lets its holder make a role, or give one a policy, only under that
  boundary or one of the kit's three below. So in an account that holds only this one, it cannot be used to make a role
  that reaches anything else. Create the boundary once, with an administrator's credentials, under its own name:

  ```
  aws iam create-policy --policy-name arvaken-stop-test-boundary --policy-document file://permissions/aws-boundary.json
  ```

  A run in your subnet (`--subnet`), or one that calls a model (`--model`), needs a boundary of its own instead, which
  allows more. Create one only to use that option, the same way, under the name given here:

  - `arvaken-stop-test-boundary-via`, from [`permissions/aws-boundary-via.json`](permissions/aws-boundary-via.json), for
    a run in your subnet. It also allows the six network actions Lambda takes to make the test agent's network
    interfaces, on every resource, so any role made under it can create and delete network interfaces, and change their
    private addresses, anywhere in your account. It denies them to any call from a function's own code, so neither the
    test agent's code nor any other function's under it can make them. The kit's policy doesn't limit whom such a role
    trusts, so anyone it trusts can do the same. <!-- [source: aws-lambda-vpc-permissions,
    aws-lambda-source-function-arn, aws-lambda-source-function-arn-not-enis] -->
  - `arvaken-stop-test-boundary-model`, from
    [`permissions/aws-boundary-model.json`](permissions/aws-boundary-model.json), for a run that calls a model. It also
    allows calling any Bedrock model, so any role made under it can call any model, billed to your account.
  - `arvaken-stop-test-boundary-via-model`, from
    [`permissions/aws-boundary-via-model.json`](permissions/aws-boundary-via-model.json), for a run that does both. It
    allows what each of the two allows.

  Before a run makes anything, the kit checks that the boundary its options need is there and is the kit's.
- **AgentCore:** [`permissions/aws-agentcore-policy.json`](permissions/aws-agentcore-policy.json), an IAM policy that
  lets its holder make a role only under the kit's boundary, `arvaken-stop-test-boundary`, its boundary for a model,
  `arvaken-stop-test-boundary-model`, or the harness's below. Each statement names only what a run makes, except
  reading your stop policy, the reads AWS allows only on every resource, and your default workload-identity directory,
  which AWS checks beside each workload identity a run reads or deletes. Its last two statements are needed only with
  `--trail`.
  <!-- [source: aws-sar-agentcore-create-agent-runtime, aws-sar-agentcore-delete-agent-runtime,
  aws-sar-agentcore-invoke-agent-runtime, aws-sar-agentcore-delete-workload-identity,
  aws-sar-agentcore-get-workload-identity] -->

  On a harness, attach a second policy beside it,
  [`permissions/aws-agentcore-harness-policy.json`](permissions/aws-agentcore-harness-policy.json). Its statements name
  only the run's harness, the runtime AWS makes for it and the memory AWS requires to make it, except reading inference
  profiles, which the kit does only for a profile you give as the model. The two are kept apart because IAM allows a
  managed policy at most 6,144 characters; create each as a managed policy. <!-- [source: aws-iam-managed-policy-size] -->

  A harness's two roles carry a boundary of their own,
  [`permissions/aws-boundary-harness.json`](permissions/aws-boundary-harness.json): the kit's boundary, and calling a
  model, taking AWS's image for a harness and taking a harness's workload token. Create it once, as the kit's:

  ```
  aws iam create-policy --policy-name arvaken-stop-test-boundary-harness --policy-document file://permissions/aws-boundary-harness.json
  ```

  AWS lists permission to create and delete a memory as required to create and delete a harness, so the kit's harness
  policy grants it, for the run's own resources only. The kit's harness has no memory, and after each run the kit checks that
  none is left. <!-- [source: aws-agentcore-harness-create-permissions, aws-agentcore-harness-delete-permissions,
  aws-sar-agentcore-create-harness] -->
- **A test copy:** the kit's own policy doesn't reach your copy. Attach a second policy beside it,
  [`permissions/aws-copy-policy.json`](permissions/aws-copy-policy.json), with your copy's region, account and name, or
  runtime ID, in place of the capitals. It lets the kit read your copy's settings and call it, and nothing else.
- **Google Cloud:** [`permissions/google-role.yaml`](permissions/google-role.yaml), a custom role for your test project:

  ```
  gcloud iam roles create arvakenStopTest --project=my-test-project --file=permissions/google-role.yaml
  ```

  To fire a deny policy, you also need the Deny Admin role (`roles/iam.denyAdmin`) on your organization.

  On a test copy, this role is enough: it lets the kit read and call every Cloud Run service in your test project, not
  your copy alone. Pointing your copy at the run's account and back is yours to do, with your own permission to update
  your copy and to act as each account.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
