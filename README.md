# EvoGAN-GP: Evolutionary Generative Adversarial Networks for PE Evasion

This repository contains the official implementation for our research on generating evasive Portable Executable (PE) malware variants using an evolutionary GAN approach. 

The framework combines Generative Adversarial Networks (GANs) with evolutionary algorithms to iteratively modify structural and behavioral features of PE files, assessing their fitness against dynamic analysis and isolated environments.

> **Disclaimer**: This project and its associated code are for **academic and research purposes only**. The repository does not contain live malware samples. The tools provided here are designed to evaluate and improve endpoint security solutions.

## Project Structure

Below is a detailed breakdown of the artifacts and modules contained within this repository, designed to support the pipeline and findings presented in our research:

### Core EvoGAN-GP Framework
* **`evogan_gp_v2.py`**: The primary executable loop. Handles the joint training cycle for the GAN elements combined with the evolutionary algorithm selection process.
* **`evaluate_evogan_samples.py`**: A utility specifically built to measure the evasion rate of generated PE variants post-training against pre-defined thresholds.
* **`pe_folder_scanner.py`**: Analyzes and extracts structural features from large dataset folders of PE files.
* **`chaff_fixer.py`**: Automatically repairs and ensures structural validity of PE headers directly following adversarial injections to guarantee execution. 
* **`config.yaml`**: The centralized configuration matrix containing experimental hyperparameters, runtime thresholds, and paths.

### Dynamic Evaluation & Orchestration
* **`dynamic.py`**: The main orchestration engine running the dynamic behavioral analysis pipeline for generated samples.
* **`cli.py` & `aim.py`**: Interfaces and tracking mechanisms to parameterize batch executions and logging.
* **`drop_v2.py` / `dropper_v2.py`**: Delivery mechanisms programmed to safely "drop" adversarial variants into the automated sandbox pipeline without host infection.

### Perturbation Engine (`Dynamic/` & Sandbox setup)
* **`Dynamic/adaptive_injector/`**: Contains the core logic (in C++ and Python) responsible for appending adaptive perturbations and structural chaff securely inside executable files.
    * `src/`: Python bindings and logic.
    * `cpp/`: Low-level C++ injection payload implementation ensuring zero execution corruption.
* **`evoganv2/`**: Contains active iterative experimental runs, tracking utilities, and batch testing routines. Includes PowerShell scripts (`*.ps1` like `check_isolation.ps1`, `simple_scan.ps1`) to capture dynamic telemetry natively within the Windows evaluation VMs.
* **`2026_*` Directories**: Repositories logging the raw historical snapshots of our test runs, isolated VM states, and CSV logs acting as verifiable checkpoints from our experiments.

### Artifacts & Logs
* **`models/`**: Repository path for model state dictionaries (`.pth`). *(Note: Large pre-trained checkpoints are hosted externally as referenced in our manuscript).*
* **`logs/`**: Raw JSON and CSV training logs containing runtime metrics used to plot paper figures.
* **`output/`**: Directory where final generation metrics and analysis reports (`analysis_report.json`) are persisted.

## Prerequisites

This project requires Python 3.8+ and runs best on a Linux environment. Some dynamic analysis scripts (e.g., PowerShell `.ps1` files under `evoganv2/`) require a Windows Sandbox or VM environment.

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
cd YOUR_REPOSITORY

# Create and activate a virtual environment
python3 -m venv .env
source .env/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### 1. Training the Model
To train the EvoGAN-GP model across your dataset:
```bash
python evogan_gp_v2.py --epochs 100 --batch-size 32
```

### 2. Evaluating Samples
Once trained, use the generator to create structural variants and evaluate their evasion rate:
```bash
python evaluate_evogan_samples.py --model-path weights/generator_model.pth --input-dir data/test_samples/
```

### 3. Generating Paper Graphs
To reproduce the figures shown in the publication:
```bash
python generate_paper_graphs.py --results-file analysis_report.json
```

## Citation

If you use this code or framework in your research, please cite our paper:

```bibtex
@inproceedings{evoganGP2026,
  title={Automated Evasive Malware Generation Using a Hybrid GAN-GP Framework},
  title={Adaptive Dynamic Evasion: A Context-Aware Process Injection Framework},
  author={Dsouza, Gabriel and Sarkar, Shuvayu},
  year={2026},
  publisher={-}
}
```

## License
This project is licensed under the MIT License - see the LICENSE file for details.
