# AWS: what tfpreflight checks

> **In short:** for the AWS provider (`hashicorp/aws`), tfpreflight checks permissions with AWS's IAM policy simulator, asks AWS whether names are taken and whether the things your plan points at exist, and checks a short list of AWS service quotas. It only reads from AWS. It never changes anything.

The four kinds of check are explained for any provider in [checks.md](../../checks.md). This page covers the AWS details.

## Versions

tfpreflight has rules for every AWS provider release from 5.98.0 to 6.71.0 (79 versions). On those versions it can block. On any other version it uses the closest rules it has, and only warns. `tfpreflight version` lists them, and `tfpreflight update` downloads rules for newer versions.

## Credentials and calls

tfpreflight uses your normal AWS login, the same one the AWS CLI uses. It loads credentials with the AWS SDK's default chain: environment variables, shared config and credentials files, SSO profiles (after `aws sso login`), `credential_process`, profiles that assume a role, and web identity logins as CI systems use them. Anything else that chain accepts works too. If the provider block names a profile, as plain text, a variable or a local, it uses that profile's credentials instead, as Terraform does. It makes only these calls:

- **Read calls** (Describe, Get, List and similar) to check names, dependencies and quotas.
- **The IAM policy simulator**, to ask whether the identity that will run the apply is allowed to make each call.
- **STS AssumeRole**, only when your provider block assumes a role, so it can look as that role.

None of them changes anything. Calls go only to AWS's official addresses, unless you point the AWS SDK elsewhere yourself (for example with `AWS_ENDPOINT_URL`). The role tfpreflight needs is in [permissions.md](permissions.md).

## 1. Missing permissions

For every step in your plan, tfpreflight asks the IAM policy simulator: *"Is the role that will run the apply allowed to do this?"* By default that's the role your provider block assumes, if it assumes one, or else the identity you're logged in as. `--principal <role ARN>` names a different one.

- Most permission rules come from the provider's source code and aren't yet proven against AWS. When the simulator simply doesn't allow a step on one of those rules, you get a warning, not a block.
- A policy that **explicitly denies** a step is different: no other policy can allow it. It blocks when AWS had everything it needed to decide and the provider always makes that call. Otherwise it's a warning that says why.
- Some AWS resources, like S3 buckets and KMS keys, carry their own access rules (resource-based policies). The simulator doesn't read those. So when one of them *might* allow the step, you get a warning instead of a block.
- Some calls are made only when a resource is created fresh, not restored from a backup or snapshot, imported or copied. For ten kinds of resource (for example a DynamoDB table, an RDS instance or an IoT certificate) tfpreflight checks the permission when your plan sets none of those sources, and skips it when the plan sets one. When a source is only known at apply, it still checks, and the warning says the permission is needed if the resource is created fresh. A denial here is always a warning.
- A denial of `ec2:RunInstances` for an `aws_instance`, and of `rds:CreateGlobalCluster` for an `aws_neptune_global_cluster`, is always a warning, because no sandbox run has confirmed those calls yet.
- Calls whose IAM permission tfpreflight doesn't know are listed under **Not checked** in `--details`.
- So are references it could not check: a value that is unknown until apply, a lookup AWS would not answer (access denied, a timeout), or a lookup this tfpreflight cannot run. Each line names the argument and says why. If your tfpreflight cannot run the lookup, install the newest release.

## 2. Names already taken

Some AWS names must be unique, like IAM role names in your account. S3 bucket names are unique across **all** AWS accounts, so the bucket that has the name may not be yours. tfpreflight asks AWS whether the name is in use before Terraform tries to create it.

If an S3 bucket name belongs to another AWS account, AWS won't say so for sure, so tfpreflight reports *couldn't check*, not a block.

CloudWatch log group names are checked too, and so are security group names within one VPC. For these, tfpreflight asks AWS for the matching items and counts only an exact match. They warn and never block, because the rules have not been verified in a sandbox account. A security group with no `vpc_id` (it goes in the default VPC) is not checked yet.

## 3. Things your plan points at that don't exist

For example, a subnet that uses an existing VPC ID. tfpreflight asks AWS whether the VPC exists, and blocks only when AWS clearly answers "not found".

When AWS says the target does not exist, tfpreflight also asks whether the same plan creates it. If the plan creates a target with that name, the finding says it is created by the same plan, but only by value, so Terraform does not create it first. If the plan creates a target with another name, you get the plain warning that it does not exist. It compares names this way:

- A name written as an ARN is compared by the name inside it. The partition must match, and so must the account and region when the ARN has them (an S3 bucket ARN has no account). An ARN from another account, region or partition is counted as a check that could not finish.
- A name that differs only in letter case is counted as a check that could not finish, because some services treat such names as one.
- For IAM roles, instance profiles, key pairs and S3 buckets (and ten other kinds: classic load balancers, Signer signing profiles, MemoryDB ACLs, clusters, snapshots and subnet groups, Neptune cluster parameter groups, EventBridge Scheduler schedule groups, Redshift snapshot schedules and QLDB ledgers), it reads the planned `name` or `name_prefix` (`key_name` or `key_name_prefix` for a key pair, `bucket` or `bucket_prefix` for a bucket). A plan that sets neither, or sets a value that is not known until apply, is counted as a check that could not finish.

None of this blocks.

An `aws_instance` is checked for three of these: its `subnet_id`, its `vpc_security_group_ids` and its `ami`. They warn and never block. An `ami` written as `resolve:ssm:...` is not looked up, because AWS resolves it at apply; it is counted as a check that could not finish.

## 4. AWS service quotas

Only these, for now:

| Quota | How it checks | Can it block? |
|---|---|---|
| EC2 vCPUs (Running On-Demand Standard instances) | Only for `aws_instance` resources of the `m6i` family whose instance type is known at plan time. It checks whether **one** instance is bigger than your whole quota. It doesn't add the vCPUs you already use or the other instances in the plan. | Yes |
| Per-region counts: VPCs, customer gateways, VPN connections, VPN concentrators (provider 6.x), launch configurations, AWS Backup plans, AWS Backup vaults | Counts what you already have plus what the plan adds, and compares that with your quota. These rules were generated rather than verified. | No. Going over is reported as couldn't check. |

## What it can't check on AWS

See [limitations.md](limitations.md): second regions and accounts, calculated regions, some `assume_role` setups, and what the policy simulator can't see.
