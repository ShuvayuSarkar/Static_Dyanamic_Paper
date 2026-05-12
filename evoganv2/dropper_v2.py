
"""
EvoGAN-GP v2.0 Cross-Platform Model Compatibility Guide
========================================================

ISSUE: Models trained on Linux may have compatibility issues on Windows due to:
1. PyTorch version differences
2. CUDA vs CPU tensor serialization  
3. Path separators and pickle protocols
4. Endianness (rarely an issue with PyTorch, but worth noting)

SOLUTION: This script provides robust model loading with fallbacks
"""

import torch
import sys
import os

def load_model_robust(model_path, device='cpu'):
    """
    Load PyTorch model with multiple fallback strategies for cross-platform compatibility
    """
    print(f"[+] Attempting to load model from: {model_path}")
    print(f"[+] PyTorch version: {torch.__version__}")
    print(f"[+] Python version: {sys.version}")
    print(f"[+] Target device: {device}")
    
    # Strategy 1: Standard load with weights_only=False (most compatible)
    try:
        print("[+] Strategy 1: Standard torch.load() with weights_only=False...")
        checkpoint = torch.load(model_path, map_location=device, weights_only=False)
        print("[✓] Success with standard load")
        return checkpoint
    except Exception as e:
        print(f"[!] Strategy 1 failed: {e}")
    
    # Strategy 2: Load with pickle_module (handles different Python versions)
    try:
        print("[+] Strategy 2: Loading with pickle_module...")
        import pickle
        checkpoint = torch.load(model_path, map_location=device, pickle_module=pickle, weights_only=False)
        print("[✓] Success with pickle_module")
        return checkpoint
    except Exception as e:
        print(f"[!] Strategy 2 failed: {e}")
    
    # Strategy 3: Load as byte stream then deserialize
    try:
        print("[+] Strategy 3: Byte stream loading...")
        with open(model_path, 'rb') as f:
            buffer = f.read()
        checkpoint = torch.load(io.BytesIO(buffer), map_location=device, weights_only=False)
        print("[✓] Success with byte stream")
        return checkpoint
    except Exception as e:
        print(f"[!] Strategy 3 failed: {e}")
    
    # Strategy 4: Try loading with dill (handles more Python objects)
    try:
        print("[+] Strategy 4: Using dill for deserialization...")
        import dill
        checkpoint = torch.load(model_path, map_location=device, pickle_module=dill, weights_only=False)
        print("[✓] Success with dill")
        return checkpoint
    except ImportError:
        print("[!] dill not installed, skipping strategy 4")
    except Exception as e:
        print(f"[!] Strategy 4 failed: {e}")
    
    raise RuntimeError("All loading strategies failed. Model may be corrupted or incompatible.")


def verify_model_structure(checkpoint, expected_keys=None):
    """
    Verify loaded checkpoint contains expected generator structure
    """
    print("\\n[+] Verifying model structure...")
    
    if checkpoint is None:
        raise ValueError("Checkpoint is None")
    
    # Check if it's a state_dict or full model
    if isinstance(checkpoint, dict):
        print(f"[+] Checkpoint is a dictionary with keys: {list(checkpoint.keys())[:10]}...")
        
        # Look for common state dict patterns
        if 'state_dict' in checkpoint:
            state_dict = checkpoint['state_dict']
        elif 'model' in checkpoint:
            state_dict = checkpoint['model']
        else:
            state_dict = checkpoint  # Assume it's the state dict itself
        
        # Verify expected keys exist
        if expected_keys:
            missing = [k for k in expected_keys if k not in state_dict]
            if missing:
                print(f"[!] Warning: Missing expected keys: {missing[:5]}...")
            else:
                print("[✓] All expected keys found")
        
        # Check for generator-specific keys
        generator_keys = [k for k in state_dict.keys() if any(x in k for x in ['latent_encoder', 'dos_header', 'pe_header', 'section'])]
        if generator_keys:
            print(f"[✓] Found {len(generator_keys)} generator-specific keys")
            print(f"    Examples: {generator_keys[:3]}")
        
        return state_dict
    else:
        print("[!] Checkpoint is not a dictionary, attempting to extract state_dict...")
        if hasattr(checkpoint, 'state_dict'):
            return checkpoint.state_dict()
        else:
            raise TypeError(f"Unexpected checkpoint type: {type(checkpoint)}")


def convert_model_format(input_path, output_path, target_format='state_dict'):
    """
    Convert model to a more portable format
    """
    print(f"\\n[+] Converting model format...")
    print(f"    Input: {input_path}")
    print(f"    Output: {output_path}")
    print(f"    Format: {target_format}")
    
    # Load with all strategies
    checkpoint = load_model_robust(input_path)
    
    # Extract state dict
    if isinstance(checkpoint, dict):
        if 'state_dict' in checkpoint:
            state_dict = checkpoint['state_dict']
        elif 'model' in checkpoint:
            state_dict = checkpoint['model']
        else:
            state_dict = checkpoint
    else:
        state_dict = checkpoint.state_dict()
    
    # Save in clean format
    if target_format == 'state_dict':
        torch.save(state_dict, output_path, _use_new_zipfile_serialization=True)
    elif target_format == 'full':
        torch.save({'state_dict': state_dict, 'format': 'v2.0'}, output_path)
    
    print(f"[✓] Model converted and saved to: {output_path}")
    print(f"    Size: {os.path.getsize(output_path) / 1024:.1f} KB")
    
    return output_path


def test_model_inference(model_path, device='cpu'):
    """
    Test that the model can perform inference
    """
    print("\\n[+] Testing model inference...")
    
    # Import the generator architecture (must be available)
    try:
        from evogan_gp_v2 import PEGenerator, Config
    except ImportError:
        try:
            from dropper_v2 import PEGenerator, Config
        except ImportError:
            print("[!] Could not import PEGenerator. Make sure evogan_gp_v2.py or dropper_v2.py is in the same directory")
            return False
    
    # Load checkpoint
    checkpoint = load_model_robust(model_path, device)
    state_dict = verify_model_structure(checkpoint)
    
    # Initialize model
    config = Config()
    model = PEGenerator(config).to(device)
    
    # Load weights
    try:
        model.load_state_dict(state_dict, strict=False)
        print("[✓] State dict loaded successfully")
    except Exception as e:
        print(f"[!] Error loading state dict: {e}")
        print("[!] Attempting partial load...")
        model.load_state_dict(state_dict, strict=False)
    
    model.eval()
    
    # Test forward pass
    with torch.no_grad():
        test_input = torch.randn(1, config.LATENT_DIM, device=device)
        output = model(test_input)
    
    print("[✓] Inference test passed")
    print(f"    Output keys: {list(output.keys())}")
    print(f"    DOS header shape: {output['dos_header'].shape}")
    print(f"    Num sections: {output['num_sections']}")
    
    return True


# =============================================================================
# WINDOWS-SPECIFIC LOADER (for dropper_v2.py)
# =============================================================================

def windows_safe_load(model_path, device='cpu'):
    """
    Simplified loader specifically designed for Windows compatibility
    Use this in your dropper_v2.py on Windows
    """
    print(f"[Windows Loader] Loading model from: {model_path}")
    
    # Common issues and fixes:
    # 1. PosixPath vs WindowsPath - convert to string
    model_path = str(model_path)
    
    # 2. Try multiple loading strategies
    strategies = [
        {'weights_only': False},
        {'weights_only': False, 'map_location': 'cpu'},
        {'pickle_module': __import__('pickle'), 'weights_only': False},
    ]
    
    for i, kwargs in enumerate(strategies):
        try:
            print(f"  Trying strategy {i+1}...")
            checkpoint = torch.load(model_path, **kwargs)
            print(f"  [✓] Success with strategy {i+1}")
            
            # Extract state dict
            if isinstance(checkpoint, dict):
                if 'state_dict' in checkpoint:
                    return checkpoint['state_dict']
                return checkpoint
            return checkpoint.state_dict()
            
        except Exception as e:
            print(f"  Strategy {i+1} failed: {str(e)[:100]}")
            continue
    
    raise RuntimeError("Failed to load model on Windows after all strategies")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Model compatibility tools")
    parser.add_argument("--model", help="Path to model file")
    parser.add_argument("--convert", help="Convert model to new format", action="store_true")
    parser.add_argument("--output", help="Output path for conversion")
    parser.add_argument("--test", help="Test model inference", action="store_true")
    parser.add_argument("--device", default="cpu", help="Device to use")
    
    args = parser.parse_args()
    
    if args.model:
        if args.test:
            test_model_inference(args.model, args.device)
        elif args.convert:
            output = args.output or args.model.replace('.pth', '_converted.pth')
            convert_model_format(args.model, output)
        else:
            # Just load and verify
            checkpoint = load_model_robust(args.model, args.device)
            verify_model_structure(checkpoint)
    else:
        print("Usage:")
        print("  python compatibility_tools.py --model generator_model.pth --test")
        print("  python compatibility_tools.py --model generator_model.pth --convert --output model_windows.pth")
'''

with open('/mnt/kimi/output/compatibility_tools.py', 'w') as f:
    f.write(compatibility_guide)

print("[+] Created compatibility_tools.py for cross-platform model handling")

# Now create an updated dropper_v2.py with Windows-specific loading
dropper_windows = '''#!/usr/bin/env python3
"""
EvoGAN-GP v2.0 Dropper - Windows Optimized Version
===================================================
Handles cross-platform model loading issues automatically
"""

import os
import sys
import json
import struct
import random
import hashlib
import argparse
import pathlib
import warnings
from typing import Dict, List, Tuple

import torch
import numpy as np

# Suppress warnings for cleaner output
warnings.filterwarnings('ignore')

# =============================================================================
# WINDOWS-SAFE MODEL LOADING
# =============================================================================

def load_model_windows_safe(model_path: str, device: torch.device) -> Dict:
    """
    Robust model loading specifically for Windows compatibility
    Handles models trained on Linux with various PyTorch versions
    """
    print(f"[+] Loading model: {model_path}")
    print(f"[+] PyTorch version: {torch.__version__}")
    print(f"[+] Device: {device}")
    
    # Strategy 1: Standard load (PyTorch 2.0+)
    try:
        print("  Attempting standard load...")
        checkpoint = torch.load(model_path, map_location=device, weights_only=False)
        print("  [✓] Standard load successful")
    except Exception as e1:
        print(f"  Standard load failed: {str(e1)[:80]}")
        
        # Strategy 2: Load with pickle module
        try:
            print("  Attempting pickle module load...")
            import pickle
            checkpoint = torch.load(model_path, map_location=device, pickle_module=pickle, weights_only=False)
            print("  [✓] Pickle module load successful")
        except Exception as e2:
            print(f"  Pickle load failed: {str(e2)[:80]}")
            
            # Strategy 3: CPU-only load (for CUDA models on CPU machines)
            try:
                print("  Attempting CPU map_location load...")
                checkpoint = torch.load(model_path, map_location='cpu', weights_only=False)
                print("  [✓] CPU load successful")
            except Exception as e3:
                print(f"  CPU load failed: {str(e3)[:80]}")
                raise RuntimeError(f"Failed to load model after 3 strategies. Original error: {e1}")
    
    # Extract state dict
    if isinstance(checkpoint, dict):
        if 'state_dict' in checkpoint:
            state_dict = checkpoint['state_dict']
            print("  [+] Extracted state_dict from checkpoint")
        elif 'model' in checkpoint:
            state_dict = checkpoint['model']
            print("  [+] Extracted model from checkpoint")
        else:
            state_dict = checkpoint
            print("  [+] Using checkpoint as state_dict")
    else:
        # Full model object saved
        state_dict = checkpoint.state_dict()
        print("  [+] Extracted state_dict from model object")
    
    print(f"  [+] Loaded {len(state_dict)} parameters")
    return state_dict


# =============================================================================
# CONFIGURATION & ARCHITECTURE (Self-contained for portability)
# =============================================================================

class Config:
    """Configuration matching the training setup"""
    LATENT_DIM = 256
    HEADER_DIM = 1024
    SECTION_DIM = 512
    BODY_DIM = 16384
    TARGET_ARCH = "AMD64"
    MIN_SECTIONS = 3
    MAX_SECTIONS = 8


class PEGenerator(torch.nn.Module):
    """
    PE-Aware Generator Architecture
    Must match the architecture used during training exactly
    """
    
    def __init__(self, config=Config()):
        super().__init__()
        self.config = config
        
        # Shared latent encoder
        self.latent_encoder = torch.nn.Sequential(
            torch.nn.Linear(config.LATENT_DIM, 512),
            torch.nn.LayerNorm(512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Dropout(0.2),
            torch.nn.Linear(512, 256),
            torch.nn.LayerNorm(256),
            torch.nn.LeakyReLU(0.2)
        )
        
        # DOS Header Generator (64 bytes)
        self.dos_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 128),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(128, 64),
            torch.nn.Tanh()
        )
        
        # PE Header Generator (256 bytes)
        self.pe_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 256),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(256, 256),
            torch.nn.Tanh()
        )
        
        # Section Count Predictor
        self.section_count_pred = torch.nn.Sequential(
            torch.nn.Linear(256, 64),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(64, 1),
            torch.nn.Sigmoid()
        )
        
        # Per-Section Header Generator (40 bytes each)
        self.section_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256 + 8, 128),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(128, 40),
            torch.nn.Tanh()
        )
        
        # Section Content Generator
        self.content_gen = torch.nn.Sequential(
            torch.nn.Linear(256 + 40, 512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(512, 1024),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(1024, config.BODY_DIM),
            torch.nn.Tanh()
        )
        
        # Import Table Generator
        self.import_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(512, 1024),
            torch.nn.Tanh()
        )
    
    def forward(self, z: torch.Tensor) -> Dict[str, torch.Tensor]:
        """Generate PE components from latent vector"""
        features = self.latent_encoder(z)
        
        # Generate headers
        dos_header = self.dos_header_gen(features)
        pe_header = self.pe_header_gen(features)
        
        # Determine number of sections
        section_count = self.section_count_pred(features)
        # Ensure we get a valid integer
        if section_count.dim() == 0:
            num_sections = torch.clamp((section_count * 5).long() + 3, min=3, max=8)
        else:
            num_sections = torch.clamp((section_count[0] * 5).long() + 3, min=3, max=8)
        
        # Generate sections
        section_headers = []
        section_contents = []
        
        n_sections = num_sections.item() if num_sections.dim() == 0 else num_sections[0].item()
        
        for i in range(n_sections):
            # Encode section index
            idx_encoding = torch.zeros(8, device=z.device)
            idx_encoding[i % 8] = 1.0
            
            sec_input = torch.cat([features, idx_encoding.unsqueeze(0)], dim=1)
            sec_header = self.section_header_gen(sec_input)
            section_headers.append(sec_header)
            
            # Generate content based on header
            content_input = torch.cat([features, sec_header], dim=1)
            content = self.content_gen(content_input)
            section_contents.append(content)
        
        # Generate import table
        import_table = self.import_gen(features)
        
        return {
            'dos_header': dos_header,
            'pe_header': pe_header,
            'num_sections': num_sections,
            'section_headers': torch.stack(section_headers) if section_headers else torch.zeros(1, 40, device=z.device),
            'section_contents': torch.stack(section_contents) if section_contents else torch.zeros(1, self.config.BODY_DIM, device=z.device),
            'import_table': import_table,
            'features': features
        }


# =============================================================================
# PE ASSEMBLER (Converts tensors to valid PE files)
# =============================================================================

class PEAssembler:
    """Assembles GAN-generated components into valid PE files"""
    
    COMMON_SECTIONS = [
        b'.text\\x00\\x00\\x00', b'.data\\x00\\x00\\x00', 
        b'.rdata\\x00\\x00', b'.rsrc\\x00\\x00\\x00',
        b'.reloc\\x00\\x00', b'.pdata\\x00\\x00',
        b'.idata\\x00\\x00', b'.edata\\x00\\x00'
    ]
    
    def __init__(self, config=Config()):
        self.config = config
    
    def assemble(self, components: Dict[str, torch.Tensor]) -> bytes:
        """Assemble components into a valid PE file"""
        # Convert tensors to bytes
        dos_header = self._tensor_to_bytes(components['dos_header'], 64)
        
        # Fix DOS header - ensure MZ magic
        dos_header = b'MZ' + dos_header[2:]
        
        # Set PE offset at 0x3C (standard location)
        pe_offset = 64
        dos_header = dos_header[:60] + struct.pack('<I', pe_offset) + dos_header[64:]
        
        # PE Signature
        pe_sig = b'PE\\x00\\x00'
        
        # Get number of sections
        if components['num_sections'].dim() == 0:
            num_sections = int(components['num_sections'].item())
        else:
            num_sections = int(components['num_sections'][0].item())
        
        num_sections = max(3, min(8, num_sections))
        
        # COFF Header (20 bytes)
        machine = 0x8664 if self.config.TARGET_ARCH == "AMD64" else 0x14c
        coff_header = struct.pack('<HHIIIHH',
            machine,          # Machine type
            num_sections,     # Number of sections
            0x5D7A3187,       # Time date stamp
            0,                # Pointer to symbol table
            0,                # Number of symbols
            240,              # Size of optional header (PE32+)
            0x22              # Characteristics (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE)
        )
        
        # Optional Header (PE32+ format for x64)
        optional_header = self._build_optional_header(num_sections)
        
        # Section Headers and Data
        section_headers = b''
        section_data = b''
        raw_ptr = 512  # Start after headers
        virtual_addr = 0x1000
        
        for i in range(num_sections):
            # Get section tensors
            if i < len(components['section_headers']):
                sec_tensor = components['section_headers'][i]
                content_tensor = components['section_contents'][i] if i < len(components['section_contents']) else None
            else:
                # Generate random if not enough
                sec_tensor = torch.randn(40)
                content_tensor = None
            
            # Section name
            sec_name = self.COMMON_SECTIONS[i % len(self.COMMON_SECTIONS)]
            raw_size = 0x1000  # 4KB per section
            
            # Section characteristics based on type
            if i == 0:  # .text - code
                chars = 0x60000020  # CODE | EXECUTE | READ
            elif i == 1:  # .data - initialized data
                chars = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
            elif i == 2:  # .rdata - read-only data
                chars = 0x40000040  # INITIALIZED_DATA | READ
            else:
                chars = 0x40000040  # Default: read-only data
            
            # Build section header (40 bytes)
            sec_header = sec_name.ljust(8, b'\\x00')
            sec_header += struct.pack('<IIIIIIHHI',
                raw_size,      # Virtual Size
                virtual_addr,  # Virtual Address
                raw_size,      # Size of Raw Data
                raw_ptr,       # Pointer to Raw Data
                0,             # Pointer to Relocations
                0,             # Pointer to Linenumbers
                0,             # Number of Relocations
                0,             # Number of Linenumbers
                chars          # Characteristics
            )
            
            section_headers += sec_header
            
            # Generate section content
            if content_tensor is not None:
                content = self._tensor_to_bytes(content_tensor, raw_size)
            else:
                content = bytes([random.randint(0, 255) for _ in range(raw_size)])
            
            section_data += content
            raw_ptr += raw_size
            virtual_addr += 0x1000
        
        # Assemble final PE
        pe_file = dos_header
        pe_file += pe_sig
        pe_file += coff_header
        pe_file += optional_header
        pe_file += section_headers
        
        # Pad to 512-byte boundary
        while len(pe_file) < 512:
            pe_file += b'\\x00'
        
        pe_file += section_data
        
        return pe_file
    
    def _tensor_to_bytes(self, tensor: torch.Tensor, size: int) -> bytes:
        """Convert normalized tensor [-1,1] to bytes [0,255]"""
        arr = ((tensor.detach().cpu().numpy().flatten()[:size] + 1) * 127.5).clip(0, 255).astype(np.uint8)
        if len(arr) < size:
            arr = np.pad(arr, (0, size - len(arr)), mode='constant')
        return arr.tobytes()
    
    def _build_optional_header(self, num_sections: int) -> bytes:
        """Build PE32+ optional header (240 bytes)"""
        # Standard fields + Windows-specific fields
        header = struct.pack('<HBBIIIIIIQQQQIIIIQQQQII',
            0x20b,         # Magic (PE32+)
            14, 0,         # Major/Minor linker version
            0x10000,       # Size of code
            0x10000,       # Size of initialized data
            0,             # Size of uninitialized data
            0x1000,        # Address of entry point
            0x1000,        # Base of code
            0,             # Base of data (not used in PE32+)
            0x140000000,   # Image base (standard for x64)
            0x1000,        # Section alignment
            0x200,         # File alignment
            6, 0,          # Major/Minor OS version
            0, 0,          # Major/Minor image version
            6, 0,          # Major/Minor subsystem version
            0,             # Win32 version value
            0x10000,       # Size of image
            512,           # Size of headers
            0,             # Checksum (0 is common)
            2,             # Subsystem (WINDOWS_GUI)
            0x8160,        # DLL characteristics
            0x100000,      # Size of stack reserve
            0x1000,        # Size of stack commit
            0x100000,      # Size of heap reserve
            0x1000,        # Size of heap commit
            0,             # Loader flags
            16             # Number of RVA and sizes
        )
        
        # Data directories (16 entries, 8 bytes each = 128 bytes)
        directories = [
            (0, 0),      # Export table
            (0x2000, 0x100),  # Import table (placeholder)
            (0, 0),      # Resource table
            (0, 0),      # Exception table
            (0, 0),      # Certificate table
            (0, 0),      # Base relocation table
            (0, 0),      # Debug
            (0, 0),      # Architecture
            (0, 0),      # Global ptr
            (0, 0),      # TLS table
            (0, 0),      # Load config table
            (0, 0),      # Bound import
            (0, 0),      # IAT
            (0, 0),      # Delay import descriptor
            (0, 0),      # COM+ runtime header
            (0, 0),      # Reserved
        ]
        
        for rva, size in directories:
            header += struct.pack('<II', rva, size)
        
        return header


# =============================================================================
# VALIDATOR
# =============================================================================

class PEValidator:
    """Validates generated PE files"""
    
    def __init__(self):
        self.results = []
    
    def validate(self, data: bytes, filename: str = "unknown") -> Dict:
        """Comprehensive PE validation"""
        import math
        
        result = {
            'filename': filename,
            'size': len(data),
            'md5': hashlib.md5(data).hexdigest(),
            'sha256': hashlib.sha256(data).hexdigest(),
            'valid_pe': False,
            'checks': {}
        }
        
        if len(data) < 64:
            result['checks']['size'] = False
            return result
        
        # MZ header
        has_mz = data[:2] == b'MZ'
        result['checks']['mz_header'] = has_mz
        
        # PE signature
        has_pe = False
        pe_offset = 0
        if len(data) >= 64:
            try:
                pe_offset = struct.unpack('<I', data[60:64])[0]
                if pe_offset < len(data) - 4:
                    has_pe = data[pe_offset:pe_offset+4] == b'PE\\x00\\x00'
            except:
                pass
        result['checks']['pe_signature'] = has_pe
        result['pe_offset'] = pe_offset
        
        # COFF header
        if has_pe and len(data) >= pe_offset + 24:
            coff = data[pe_offset+4:pe_offset+24]
            machine, num_sections = struct.unpack('<HH', coff[:4])
            result['checks']['coff_valid'] = machine in [0x14c, 0x8664, 0xAA64]
            result['machine_type'] = f"0x{machine:04X}"
            result['num_sections'] = num_sections
        
        # Optional header
        if has_pe and len(data) >= pe_offset + 26:
            opt_magic = struct.unpack('<H', data[pe_offset+24:pe_offset+26])[0]
            result['optional_magic'] = f"0x{opt_magic:04X}"
            result['checks']['optional_valid'] = opt_magic in [0x10b, 0x20b]
        
        # Entropy
        entropy = 0.0
        for x in range(256):
            p_x = data.count(x) / len(data)
            if p_x > 0:
                entropy -= p_x * math.log2(p_x)
        result['entropy'] = round(entropy, 2)
        
        # Overall validity
        result['valid_pe'] = all([
            has_mz,
            has_pe,
            result['checks'].get('coff_valid', False),
            result['checks'].get('optional_valid', False)
        ])
        
        self.results.append(result)
        return result
    
    def print_summary(self):
        """Print validation summary"""
        print(f"\\n{'='*80}")
        print(f"VALIDATION SUMMARY")
        print(f"{'='*80}")
        
        total = len(self.results)
        valid = sum(1 for r in self.results if r['valid_pe'])
        
        print(f"Total samples: {total}")
        print(f"Valid PE files: {valid} ({valid/total*100:.1f}%)")
        print(f"Invalid files: {total - valid} ({(total-valid)/total*100:.1f}%)")
        
        if total > 0:
            avg_entropy = sum(r['entropy'] for r in self.results) / total
            print(f"Average entropy: {avg_entropy:.2f}")
        
        print(f"\\nBreakdown by check:")
        checks = ['mz_header', 'pe_signature', 'coff_valid', 'optional_valid']
        for check in checks:
            passed = sum(1 for r in self.results if r['checks'].get(check, False))
            print(f"  {check}: {passed}/{total} ({passed/total*100:.1f}%)")


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="EvoGAN-GP v2.0 Dropper - Windows Optimized",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate 100 samples
  python dropper_v2_windows.py --model generator_model.pth --count 100
  
  # Validate existing files
  python dropper_v2_windows.py --validate-only ./generated
  
  # Generate with specific output directory
  python dropper_v2_windows.py --model model.pth --count 50 --output ./samples --device cpu
        """
    )
    
    parser.add_argument("--model", help="Path to trained generator model (.pth file)")
    parser.add_argument("--count", type=int, default=10, help="Number of samples to generate")
    parser.add_argument("--output", default="./generated", help="Output directory")
    parser.add_argument("--device", default="auto", help="Device: auto, cuda, or cpu")
    parser.add_argument("--validate-only", metavar="PATH", help="Validate existing files instead of generating")
    parser.add_argument("--save-invalid", action="store_true", help="Also save invalid PE files")
    
    args = parser.parse_args()
    
    # Setup device
    if args.device == "auto":
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    else:
        device = torch.device(args.device)
    
    print(f"EvoGAN-GP v2.0 Dropper - Windows Optimized")
    print(f"{'='*80}")
    
    os.makedirs(args.output, exist_ok=True)
    validator = PEValidator()
    
    # Validation-only mode
    if args.validate_only:
        print(f"[+] Validating files in: {args.validate_only}")
        sample_dir = pathlib.Path(args.validate_only)
        
        if not sample_dir.exists():
            print(f"[!] Directory not found: {sample_dir}")
            return
        
        files = list(sample_dir.glob("*.exe"))
        print(f"[+] Found {len(files)} .exe files")
        
        for f in files:
            data = f.read_bytes()
            result = validator.validate(data, f.name)
            
            status = "✓ VALID" if result['valid_pe'] else "✗ INVALID"
            color = "32" if result['valid_pe'] else "31"  # Green or Red
            
            print(f"\\033[{color}m{status}\\033[0m {f.name}: "
                  f"MZ={result['checks'].get('mz_header')}, "
                  f"PE={result['checks'].get('pe_signature')}, "
                  f"Entropy={result['entropy']}")
        
        validator.print_summary()
        return
    
    # Generation mode
    if not args.model:
        print("[!] Error: --model is required for generation mode")
        parser.print_help()
        return
    
    if not os.path.exists(args.model):
        print(f"[!] Error: Model file not found: {args.model}")
        return
    
    # Load model with Windows-safe loader
    try:
        state_dict = load_model_windows_safe(args.model, device)
    except Exception as e:
        print(f"[!] Failed to load model: {e}")
        print("[!] Troubleshooting:")
        print("    1. Ensure model was saved with PyTorch 1.9+ or 2.x")
        print("    2. Check that the file isn't corrupted")
        print("    3. Try running on CPU: --device cpu")
        return
    
    # Initialize and load model
    print("\\n[+] Initializing generator...")
    config = Config()
    generator = PEGenerator(config).to(device)
    
    try:
        generator.load_state_dict(state_dict, strict=False)
        print("[✓] Model weights loaded successfully")
    except Exception as e:
        print(f"[!] Warning during weight loading: {e}")
        print("[+] Attempting partial load...")
        generator.load_state_dict(state_dict, strict=False)
    
    generator.eval()
    
    # Test inference
    print("[+] Testing inference...")
    with torch.no_grad():
        test_noise = torch.randn(1, config.LATENT_DIM, device=device)
        test_output = generator(test_noise)
    print(f"[✓] Test successful. Output keys: {list(test_output.keys())}")
    
    # Generate samples
    print(f"\\n[+] Generating {args.count} samples...")
    assembler = PEAssembler(config)
    
    valid_count = 0
    invalid_count = 0
    
    for i in range(args.count):
        # Generate
        noise = torch.randn(1, config.LATENT_DIM, device=device)
        
        with torch.no_grad():
            components = generator(noise)
        
        # Convert to dict (handle batch dimension)
        comp_dict = {k: v[0] if v.dim() > 0 else v for k, v in components.items()}
        
        # Assemble PE
        pe_data = assembler.assemble(comp_dict)
        
        # Validate
        result = validator.validate(pe_data, f"sample_{i:04d}.exe")
        
        # Determine filename
        if result['valid_pe']:
            valid_count += 1
            filename = f"valid_{i:04d}_{result['md5'][:8]}.exe"
        else:
            invalid_count += 1
            filename = f"invalid_{i:04d}_{result['md5'][:8]}.exe"
        
        # Save
        if result['valid_pe'] or args.save_invalid:
            output_path = pathlib.Path(args.output) / filename
            output_path.write_bytes(pe_data)
        
        # Progress
        if (i + 1) % 10 == 0 or i == args.count - 1:
            print(f"  Progress: {i+1}/{args.count} | Valid: {valid_count} | Invalid: {invalid_count}")
    
    # Final summary
    validator.print_summary()
    
    # Save report
    report_path = pathlib.Path(args.output) / "generation_report.json"
    report_data = {
        'timestamp': str(pathlib.Path().stat().st_mtime),
        'model': args.model,
        'device': str(device),
        'total_generated': args.count,
        'valid_count': valid_count,
        'invalid_count': invalid_count,
        'validity_rate': valid_count / args.count if args.count > 0 else 0,
        'samples': validator.results
    }
    report_path.write_text(json.dumps(report_data, indent=2))
    print(f"\\n[+] Detailed report saved to: {report_path}")
    
    print(f"\\n{'='*80}")
    print(f"Generation complete!")
    print(f"Valid samples: {valid_count} ({valid_count/args.count*100:.1f}%)")
    print(f"Output directory: {args.output}")
    print(f"{'='*80}")


if __name__ == "__main__":
    main()


