# Roadmap

Goal: detect known attack families on a network the model never trained on.
Rules: `experiments/xdg/protocol.md`, `docs/data-contract.md`, results in `experiments/xdg/ledger.md`.

## Scaffold
- [x] Restore source into this folder
- [x] Protocol draft
- [x] Data contract draft
- [ ] Lock protocol (pass mark, final domain, family coverage)
- [ ] Harness in `src/talos/model/` and `experiment/`: train, leave-one-domain-out, per-family results, enforced roles
- [ ] Run records and leakage tests, proven on toy data

## Build
- [ ] Schedule labels and hand-checked test sample
- [ ] Zero-shot baselines
- [ ] Local-benign baselines
- [ ] Audited non-CIC domains
- [ ] One improvement at a time: probe pruning, per-network normalisation, domain adaptation

Autoencoder/TabCL labelling waits until labels are shown to be the bottleneck.

## Evidence
- Cantone 2024, cross-dataset generalisation: https://arxiv.org/abs/2402.10974
- Layeghy and Portmann 2022: https://arxiv.org/abs/2205.04112
- Apruzzese et al. 2022, cross-evaluation: https://arxiv.org/abs/2203.04686
- DI-NIDS: https://arxiv.org/abs/2210.08252
- Flood et al. 2024, dataset design smells: https://detlearsom.github.io/pubs/BadSmells-EuroSP24-finaldraft.pdf
- Zaro 2026, unseen families (preprint): https://arxiv.org/abs/2611.00713
- Gulrajani and Lopez-Paz 2020: https://arxiv.org/abs/2007.01434
- Gardner et al. 2023, TableShift: https://arxiv.org/abs/2312.07577
