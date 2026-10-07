# TB-IBE Vault

以門檻盲式 IBE 為基礎的加密檔案分享平台：任何單一管理員或金鑰機構都無法解密使用者檔案，部分機構故障時系統仍能運作。

> 研究原型，未經安全稽核，請勿用於正式環境。

## 開發

```bash
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check .
pytest
```

## 文件

- [開發時程與版本控制規劃](tbibe-vault-plan.md)
- [ADR-001：系統架構與威脅模型](docs/adr/001-architecture-and-threat-model.md)
- [TB-IBE 協定規格](docs/spec/01-tbibe-spec.md)
