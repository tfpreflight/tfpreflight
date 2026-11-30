# Changelog

All notable changes to tfpreflight are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

- Changed: when a check could not finish for some resource, the result line no longer has a green tick. It reads `! No problems found in the checks that finished.` (yellow), with the line under it saying how many resources had a check that could not finish. A result where every check finished still reads `✓ No problems found in the checks tfpreflight ran.` The exit code and the JSON output do not change. Seen on a plan that adds more VPCs than the quota allows: the quota check cannot finish, and the old output showed a green tick.
- Changed: when the result says `AWS returned an unexpected error` (or `unexpected HTTP error`), tfpreflight now also writes the original error text to stderr, without `--debug`. Account numbers are hidden and ARNs cut to their resource part, and at most 5 distinct errors are written. Before, the text was kept only for `--debug`, so a one-off failure could not be looked at afterwards. The result and the JSON output do not change.
- Fixed: an AWS error that says `StatusCode: 503` (the way the AWS SDK writes it) now gets the same short reason as `HTTP 503`: "AWS returned an unexpected HTTP error". Before, it fell through to the generic "unexpected error".

## 0.1.0-beta.10 (2026-11-28)

Two false alarms are fixed in this release.

- Fixed (false alarm): when a reference is a full ARN and the same plan creates the thing it points to, tfpreflight compared the whole ARN with the planned name, so it never matched and said "does not exist" for something the plan creates. It now compares the name inside the ARN, and gives the finding for a dependency that Terraform does not order. This applies to references such as a Lambda function ARN, an IAM user ARN, a DynamoDB table ARN or an EKS cluster ARN.
- Fixed (false alarm): a name that differs from the planned name only in letter case was reported as "does not exist". It is now counted as a check that could not finish, because some services treat such names as one.
- Changed: an ARN is matched to a thing in this plan only when its partition matches, and its account and region match where the ARN has them (an S3 bucket ARN has no account). An ARN from another account, region or partition is counted as a check that could not finish, not as "does not exist".
- New: for user-named IAM roles, instance profiles, key pairs and S3 buckets, and ten other kinds of resource, tfpreflight now reads the planned `name` or `name_prefix` (`key_name` or `key_name_prefix` for a key pair, `bucket` or `bucket_prefix` for a bucket). A missing reference that does not match any name created in the plan gets a warning instead of "could not be checked". A plan that sets neither, or sets a value that is not known until apply, stays "could not be checked". This needs the rules built for this release; a rules file for an older release is read as before.
- Rules were rebuilt for all 79 provider versions (5.98.0 to 6.71.0). Only the dependency rules changed, and only by the two new fields on 14 kinds of resource.
- None of this blocks. Every finding keeps its severity (a warning), and a case it cannot decide is "could not be checked".
- Docs: `docs/providers/aws/checks.md` and `docs/providers/aws/limitations.md` describe how a target created by the same plan is matched, and which kinds still cannot be compared.

## 0.1.0-beta.9 (2026-11-24)

- New: three kinds of resource now get a warning when their name is already taken: a load balancer (`aws_lb`), a DB subnet group and an Auto Scaling group. tfpreflight asks AWS, and it counts only an exact match of a name that is known when the plan is made (a literal, not a value AWS picks during the apply). A name that is not known yet is not looked up. These warn and never block, because the rules come from provider source and AWS metadata and have not been verified in a sandbox account.
- New: five more references are checked, and a missing target now gets a warning: the `role` of an `aws_iam_role_policy` and of an `aws_iam_role_policy_attachment`, the `iam_instance_profile` and `key_name` of an `aws_instance`, and the `zone_id` of an `aws_route53_record` (a `/hostedzone/` prefix is dropped before the lookup). These warn and never block, because they come from provider tests and documentation and have not been verified in a sandbox account.
- Fixed: for six lookups, AWS's "not found" answer was not recognised, so a missing resource was counted as a check that could not finish. It is now a warning, as for other resources. The lookups are: load balancer target groups and listener rules (`DescribeTargetGroups`, `DescribeRules`), ElastiCache user groups, MemoryDB snapshots and subnet groups, and Redshift snapshots. The rules had the Go name of the error where AWS sends a different code.
- New: create permissions are now checked for calls that had none: `s3:GetObject` for reading an S3 object, `s3:GetLifecycleConfiguration` and `s3:PutLifecycleConfiguration` for bucket lifecycle rules, `cloudfront:CreateDistribution`, and `dynamodb:RestoreTableToPointInTime` when a table is restored. A denial warns and never blocks. Tags on a CloudFront distribution still need `cloudfront:TagResource`, which is checked only when tags are set, as before.
- Fixed: ECS and S3 resources no longer show a call named `Options` as one that could not be checked. It is a function of the AWS client, not a call to AWS.
- Changed: the built-in table of resources whose IDs AWS picks is gone. The rules carry the same information, so what you see does not change.
- Rules were rebuilt for all 79 provider versions (5.98.0 to 6.71.0).
- Docs: `docs/providers/aws/limitations.md` lists what is still not checked: the names of an IAM policy and a Lambda permission, the subnets of an Auto Scaling group and of a DB subnet group (left out on purpose), `aws_alb` names, and the create calls that have no permission rule yet.

## 0.1.0-beta.8 (2026-11-17)

- New: an `aws_instance` whose `ami` names an image that does not exist now gets a warning ("AWS can't find AMI ami-... in this account and region; unless it is in another account, apply will fail"). At apply this is `InvalidAMIID.NotFound`. A value that is not an image ID, such as `resolve:ssm:/aws/service/...`, is not looked up: AWS resolves it when it launches the instance. It is counted as a check that could not finish, and it is never reported as wrong.
- New: the `aws_instance` `ami` check is marked as needing this release, with a new feature name, `resolve-values`. A release before this one skips the check when it reads the rules: no lookup, no warning, and one line to stderr, "1 newer check needs a newer tfpreflight". Without the mark, beta.7 would look up a `resolve:ssm:` value as if it were an image ID and warn about a value that is fine. To get the `ami` check, upgrade to this release.
- New: an `aws_instance` whose `vpc_security_group_ids` names a security group that does not exist now gets a warning. At apply this is `InvalidGroup.NotFound`. Only `vpc_security_group_ids` is checked, not `security_groups` (names). Both new instance checks warn and never block, because the rules come from provider source and have not been verified in a sandbox account.
- New: ten kinds of resource have a create call that the provider makes only when the resource is created fresh, not restored from a backup or snapshot, imported or copied: a DynamoDB table (`dynamodb:CreateTable`), an RDS instance, an RDS cluster, a DocumentDB cluster, an imported ACM certificate, an Auto Scaling attachment, three FSx file systems and an IoT certificate. tfpreflight now checks the permission for each when the plan sets none of those sources, and skips it when the plan sets one. When a source is only known at apply, it still checks, and the warning says the permission "is needed if the resource is created fresh". A denied call warns and never blocks. Before, these showed as "may call" and were not checked, so a role denied `dynamodb:CreateTable` got no warning.
- Changed: the provider's retry loop (`backoff.NewLoop`) always makes its call at least once, so tfpreflight now knows that `ec2:RunInstances` is made for an `aws_instance`, and `rds:CreateGlobalCluster` for an `aws_neptune_global_cluster`. A denial of either warns and never blocks, until a sandbox run confirms the call. Other resources that use the same permission are not affected.
- Changed: the rules now say, for four more kinds of resource, that AWS picks their IDs (instance, transit gateway, directory and SageMaker domain). The built-in table that held this is still in this release, so what you see does not change.
- Rules were rebuilt for all 79 provider versions (5.98.0 to 6.71.0). In 5.98.0 to 5.100.0 the provider's code differs, and the `RunInstances` call stays "may call" there.
- Docs: `docs/providers/aws/limitations.md` lists the create calls that stay "may call": those the provider decides only during the apply, and those tfpreflight does not check yet.

## 0.1.0-beta.7 (2026-11-14)

- New: a CloudWatch log group name that is already taken now gets a warning that a log group with that name already exists. tfpreflight asks AWS for the log groups whose names start with the name, and it counts only an exact match. At apply this is `ResourceAlreadyExistsException`.
- New: a security group name that is already taken in the same VPC now gets a warning. Only a group with the same name in the same VPC counts: the same name in another VPC is fine. At apply this is `InvalidGroup.Duplicate`. A security group in a VPC that the same plan creates is not looked up and is not reported as unchecked, because a new VPC is empty. These two warn and never block, because the rules come from provider source and AWS metadata and have not been verified in a sandbox account.
- Not checked yet: a security group with no `vpc_id` (it goes in the default VPC). It is counted as a check that could not finish.
- New: an `aws_instance` whose `subnet_id` names a subnet that does not exist now gets a warning ("AWS can't find subnet subnet-... in this account and region; unless it is in another account, apply will fail"). The rule was already in the downloadable rules; it is now in the rules built into this release. A test runs the built program against a fake AWS that answers "subnet not found".
- Rules were rebuilt for all 79 provider versions (5.98.0 to 6.71.0).
- Changed: the rules format is now version 3. **0.1.0-beta.6 and earlier cannot read it**, so from the first version 3 rules download on, they keep the rules they have and get no more rule updates. `tfpreflight update` on those releases says the rules need a newer tfpreflight. To keep getting rule updates, upgrade to this release.
- New: a rule can say which feature of tfpreflight it needs. A release that does not have that feature skips the rule: no lookup, no "unsupported", no change to the result. It prints one line to stderr, "N newer checks need a newer tfpreflight". New kinds of rules in the future will therefore not cut off this release the way version 3 cuts off the earlier ones.

## 0.1.0-beta.6 (2026-11-06)

- Fixed: a clean result no longer says "Checked N of M resources fully", which read as everything being checked. It now says `✓ No problems found in the checks tfpreflight ran.` Under it, when they apply, one line counts the resources that had a check that could not finish, and one counts the resources that were only checked for permissions because tfpreflight has no other checks for them yet. A real apply of an instance in a subnet that does not exist (nothing connects `aws_instance.subnet_id` to a subnet yet) got "No problems found. Checked 1 of 1 resource fully." The same lines replace the old count under a failure or a warning. The JSON counts and the verdict values are unchanged.
- Docs: `docs/providers/aws/limitations.md` now lists what is not checked yet: the `subnet_id` of an `aws_instance`, a CloudWatch log group name that is already taken, and a security group name that is already taken in the same VPC.

## 0.1.0-beta.5 (2026-11-06)

- Fixed: a plan that creates a security group (or any of 14 other types whose ids AWS assigns) no longer hides a missing one named by a literal id. Before, a rule such as `referenced_security_group_id = "sg-..."` in a plan that also created a security group was counted as a partial check and nothing was said in the short output. It now warns, as it does in a plan with no security group: "AWS can't find security group sg-... in this account and region; unless it is in a peered VPC or another account, apply will fail." It never blocks. The types are security group, transit gateway, directory, EBS snapshot, network interface, instance, EFS file system, Prometheus workspace, Transfer server, VPC endpoint service, SageMaker domain, traffic mirror filter, SSM maintenance window, Service Catalog tag option and IPAM resource discovery.

## 0.1.0-beta.4 (2026-11-06)

- Fixed: the colors announced in beta.3 did not appear, in any terminal. beta.3 printed plain text because the check could not see that its output was a terminal. They now show, and a test runs the built program on a pseudo-terminal under both of its names, `tfpreflight` and `tfp`. An empty `NO_COLOR` no longer matters: only a non-empty value turns color off, as no-color.org says.

## 0.1.0-beta.3 (2026-11-05)

- The default output is colored in a terminal: `FAIL` and the failing result line red, `WARN` and warning result lines yellow, a clean result green, resource addresses bold. It stays plain when piped, with `NO_COLOR` set, with `TERM=dumb`, on Windows, with `--details` and with `--format=json`.

## 0.1.0-beta.2 (2026-11-05)

- Also available as `tfp`, a short name for `tfpreflight`: Homebrew and the install script add it as a link, e.g. `tfp check`.
- Fixed: a provider block with `profile = var.aws_profile` (or a local) no longer makes tfpreflight skip every AWS check. The profile is read the way the region is, and the AWS checks use that profile's credentials, as Terraform does.
- The same variable and local forms now work for `assume_role`'s `role_arn` and `external_id` and for `allowed_account_ids`.
- Fixed: when the profile you chose (`AWS_PROFILE`, or the provider block's `profile`) gives no credentials, the result now says why, in the AWS SDK's words, instead of "no AWS credentials found". An SSO login that has expired or was never done is named with the command that fixes it (`aws sso login --profile <name>`), and a profile that is not in your AWS config is named. Credentials are loaded by the AWS SDK's default chain, as before: SSO, `credential_process`, assume-role and web identity profiles all work, and tests now cover each.
- Fixed: a reference check that could not finish (counted as `partial` under Dependencies) was only a number. It is now listed under **Not checked** in `--details` with the argument and the reason. When the reason is that this tfpreflight cannot run the rule's lookup, it says to install the newest release. These notes are information only: they never warn and never block.
- Fixed: a reference such as `referenced_security_group_id = "sg-0123456789abcdef0"` was counted as a partial check and nothing was said about it, because AWS answers a lookup for that ID with `InvalidGroupId.Malformed`, not "not found". An EC2 `*.Malformed` answer to the ID the lookup sent is now a warning: "AWS says sg-0123456789abcdef0 is not a valid security group ID; apply will fail." It never blocks. `--debug` now names the argument on each dependency line.
- Fixed: when AWS says a referenced resource does not exist but tfpreflight has not confirmed that the create fails, the warning now says what AWS answered and when it could still be wrong: "AWS can't find security group sg-0123456789abcdef0 in this account and region; unless it is in a peered VPC or another account, apply will fail." The result line reads `! 1 warning to check, and apply will probably fail. Not blocking: tfpreflight has not confirmed that AWS rejects this create.` The verdict is `PASSED WITH WARNINGS (PARTIAL)` when a passed run has warnings.
- Rules now cover every AWS provider release from 5.98.0 to 6.71.0 (79 versions).

## 0.1.0-beta.1 (2026-10-28)

First public beta. AWS is the first supported provider.

- Checks a Terraform or OpenTofu plan for problems that would make the apply fail, before you run it.
- Checks whether the identity that runs the apply is allowed to make each AWS call the plan needs, using the IAM policy simulator.
- An explicit deny is always shown. It blocks when AWS had everything it needed to decide and the provider always makes that call; otherwise it is a warning that says why.
- Finds names that are already taken, such as S3 buckets and IAM roles.
- Finds things the plan depends on that do not exist, such as a VPC a subnet points at.
- Checks some AWS service limits the plan would go past, such as EC2 vCPUs and VPCs per region.
- Warns about resources the plan destroys or replaces, and values only known during the apply.
- A short default output: one line per problem with what to do about it, and a result line that says how many resources were fully checked. `--details` shows the full report, `--format=json` the same result as JSON.
- Reports each result as blocking, a warning, or couldn't check, and fails only on what it is sure about unless you ask for more. When the AWS checks could not run or got no answer, the result says so and is never shown as a pass.
- Knows 61 AWS provider versions (5.98.0 to 6.70.0) and can block on those; on other versions it only warns. `tfpreflight update` downloads signed rules for newer versions.
- Only reads from AWS, enforced in code, and sends nothing anywhere else. The default output never shows account IDs or full ARNs.
- A `.tfpreflight.yml` settings file and exit codes for CI.
- `tfpreflight check --report` writes a redacted file for reporting a wrong result.
- Installs with Homebrew or a script that checks the download's checksum and, with cosign, its signature.
