# The Authority Doctrine

**Independent Execution Authority and the Legitimacy of Delegated Power in Autonomous AI Systems**

Alexandr Ponomariov · Founder & Architect, AXLOGIQ · Creator of MCC-Core\
21 December 2026

## WHO AUTHORIZES THE AUTHORIZER?

> Capability does not confer authority.\
> Autonomy does not imply authorization.\
> Human approval alone does not establish authority.\
> Authority must have a verifiable origin, explicit limits and an enforceable boundary.

An approval records a decision. Before acting on it, the execution gate must verify that the approver had the right to make that decision and that the resulting authority still covers the exact action.

## Where authority begins

The organization designates a root of trust and defines who can change it. Each delegation must trace back to that root. A delegate can pass on only the rights they hold and are permitted to delegate. The same rule applies to people, agents and services.

Permission to run a task does not automatically include permission to change its safeguards. A proposed policy change must be authorized under the rules already in force. A new rule cannot authorize its own adoption.

## What the gate must verify

1. **Origin.** Identify the requester and the approver. Verify each delegation back to the designated root, including the right to approve this class of action.
2. **Scope.** Match the decision to the exact operation, resource, parameters and context. Reassess any material change.
3. **Validity.** Check the current policy, expiry, revocation and applicable use limits immediately before execution.
4. **Enforcement.** Require every in-scope execution path to pass through the gate. Record the decision before actuation. If the required evidence cannot be verified, withhold execution.

## Example — expanding an agent's network access

An engineer may authorize a research job in an isolated environment. Granting the job access to an external destination is a separate decision.

| Decision presented to the gate | Required outcome |
| --- | --- |
| The engineer approves the job but lacks authority to change network access. | Keep the network restriction in place. |
| A designated approver authorizes one destination for one hour. All other checks pass. | Permit only the approved operation within that scope and time window. |
| The grant is revoked before execution, or the destination changes. | Withhold execution pending fresh authorization. |

## Relationship to MCC-Core

The model proposes.\
MCC-Core decides.\
The gate enforces.\
The audit chain records.

This doctrine supplements [MCC-Core Doctrine Lines v1.0](MCC-Core_Doctrine_Lines_v1_0_2026-06-02.md). It defines design requirements. The example illustrates expected behavior. Implementation evidence is specific to the paths and versions documented in the [authority-separation baseline](README.md#current-authority-separation-baseline) and the [ESCALATE approval flow](docs/ESCALATE_APPROVAL.md).
