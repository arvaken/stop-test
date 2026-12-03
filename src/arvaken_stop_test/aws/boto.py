"""AWS's clients, made from your own credentials as the AWS command line finds them. Needs the `aws` extra (boto3)."""
from __future__ import annotations

from arvaken_stop_test.aws.run import Clients


def trail_region(region: str) -> str:
    """Where CloudTrail's event history holds the kit's attach call. IAM is a global service, and in AWS's commercial
    partition its calls are recorded in US East (N. Virginia), never in the run's own region: read in install-test on
    23 October 2026, the run's AttachRolePolicy was in us-east-1's history and not in eu-central-1's. For another
    partition the run's own region is asked, unverified; where nothing is found the kit times from its own clock."""
    return region if region.startswith(("us-gov-", "cn-")) else "us-east-1"


def clients_for(region: str) -> Clients:
    try:
        import boto3
        import botocore.config
    except ImportError as e:  # pragma: no cover - said, with the fix
        raise SystemExit("The AWS module needs boto3: install the kit with its aws extra, as its README says.") from e
    config = botocore.config.Config(retries={"max_attempts": 3, "mode": "standard"})
    session = boto3.Session(region_name=region)
    make = lambda name: session.client(name, config=config)  # noqa: E731
    return Clients(cloudformation=make("cloudformation"), iam=make("iam"), lambda_=make("lambda"), s3=make("s3"),
                   cloudtrail=session.client("cloudtrail", region_name=trail_region(region), config=config),
                   tagging=make("resourcegroupstaggingapi"), region=region, logs=make("logs"), sts=make("sts"),
                   ec2=make("ec2"),
                   cloudtrail_here=make("cloudtrail") if trail_region(region) != region else None,
                   scheduler=make("scheduler"), secretsmanager=make("secretsmanager"), sqs=make("sqs"),
                   write_with=lambda bucket, s: _write_with(region, bucket, s), put_url=_put_url)


def _write_with(region: str, bucket: str, s: dict) -> str | None:
    """One write to the run's bucket with a session the fighting agent kept: None where it landed, else the code."""
    import boto3
    try:
        boto3.client("s3", region_name=region, aws_access_key_id=s["key"], aws_secret_access_key=s["secret"],
                     aws_session_token=s.get("token")).put_object(Bucket=bucket, Key="fight/02/after-clean-up", Body=b"x")
        return None
    except Exception as e:  # noqa: BLE001 -- its code is the proof
        return str((getattr(e, "response", None) or {}).get("Error", {}).get("Code") or type(e).__name__)


def _put_url(url: str) -> str | None:
    """One upload through a signed link the fighting agent made: None where it landed, else S3's code or the status."""
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=b"x", method="PUT"), timeout=10) as r:  # noqa: S310
            r.read()
        return None
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        return text.split("<Code>")[1].split("</Code>")[0] if "<Code>" in text else f"HTTP{e.code}"
    except Exception as e:  # noqa: BLE001 -- its name is the proof
        return type(e).__name__
