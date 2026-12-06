"""Companion CLI: verifies exported ZIPs on the receiving team's computer.

The CLI runs offline. It reads the ZIP, a separately delivered checkpoint, the
team's policy file and its pinned public keys, then decides Accept, Hold or
Reject and signs a receipt with the receiving team's key. It never imports the
server or calls the network; CI enforces this.

Modules follow the receiver flow in A4 view 09:
    screen    freeze the ZIP, hash it, enforce structure and size limits    Saeed
    policy    load the ReceiverPolicy and build the trusted key ring        Saeed
    verifier  run the core checks and collect CheckResults                  Saeed
    context   compare the manifest with the expected transfer               Saeed
    history   validate the checkpoint against saved history (view 06)      Saeed
    decision  apply the Reject, Hold, Accept rule (+3)                      Saeed
    report    build and hash the VerificationReport                         Saeed
    store     durable receiver state, transfers and audit                   Saeed
    main      command-line entry point                                      Saeed
The detached receipt (+4) uses eviseal.core.receipt, owned by Faisal.

Owner: Saeed Alzahrani (@salza93)
Design: A4 views 03, 05, 06 and 09, docs/architecture.md (companion CLI)
"""
