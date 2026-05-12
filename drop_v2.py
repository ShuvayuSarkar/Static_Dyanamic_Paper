#!/usr/bin/env python3
"""
EvoGAN-GP v2.0 Dropper - Windows Optimized Version (FIXED)
============================================================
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

warnings.filterwarnings('ignore')

# =============================================================================
# WINDOWS-SAFE MODEL LOADING
# =============================================================================

def load_model_windows_safe(model_path: str, device: torch.device) -> Dict:
    """Robust model loading for Windows compatibility"""
    print(f"[+] Loading model: {model_path}")
    print(f"[+] PyTorch version: {torch.__version__}")
    print(f"[+] Device: {device}")
    
    strategies = [
        {'weights_only': False},
        {'weights_only': False, 'map_location': 'cpu'},
    ]
    
    for i, kwargs in enumerate(strategies):
        try:
            print(f"  Trying strategy {i+1}...")
            checkpoint = torch.load(model_path, **kwargs)
            print(f"  [✓] Success with strategy {i+1}")
            break
        except Exception as e:
            print(f"  Strategy {i+1} failed: {str(e)[:80]}")
            if i == len(strategies) - 1:
                raise RuntimeError(f"Failed to load model: {e}")
    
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
    
    print(f"  [+] Loaded {len(state_dict)} parameters")
    return state_dict


# =============================================================================
# CONFIGURATION
# =============================================================================

class Config:
    LATENT_DIM = 256
    HEADER_DIM = 1024
    SECTION_DIM = 512
    BODY_DIM = 16384
    TARGET_ARCH = "AMD64"
    MIN_SECTIONS = 3
    MAX_SECTIONS = 8


# =============================================================================
# GENERATOR
# =============================================================================

class PEGenerator(torch.nn.Module):
    """PE-Aware Generator"""
    
    def __init__(self, config=Config()):
        super().__init__()
        self.config = config
        
        self.latent_encoder = torch.nn.Sequential(
            torch.nn.Linear(config.LATENT_DIM, 512),
            torch.nn.LayerNorm(512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Dropout(0.2),
            torch.nn.Linear(512, 256),
            torch.nn.LayerNorm(256),
            torch.nn.LeakyReLU(0.2)
        )
        
        self.dos_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 128),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(128, 64),
            torch.nn.Tanh()
        )
        
        self.pe_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 256),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(256, 256),
            torch.nn.Tanh()
        )
        
        self.section_count_pred = torch.nn.Sequential(
            torch.nn.Linear(256, 64),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(64, 1),
            torch.nn.Sigmoid()
        )
        
        self.section_header_gen = torch.nn.Sequential(
            torch.nn.Linear(256 + 8, 128),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(128, 40),
            torch.nn.Tanh()
        )
        
        self.content_gen = torch.nn.Sequential(
            torch.nn.Linear(256 + 40, 512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(512, 1024),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(1024, config.BODY_DIM),
            torch.nn.Tanh()
        )
        
        self.import_gen = torch.nn.Sequential(
            torch.nn.Linear(256, 512),
            torch.nn.LeakyReLU(0.2),
            torch.nn.Linear(512, 1024),
            torch.nn.Tanh()
        )
    
    def forward(self, z: torch.Tensor) -> Dict[str, torch.Tensor]:
        """Generate PE components"""
        batch_size = z.size(0)
        features = self.latent_encoder(z)
        
        dos_header = self.dos_header_gen(features)
        pe_header = self.pe_header_gen(features)
        
        section_count = self.section_count_pred(features)
        
        # Handle batch - use first item's prediction for all
        if section_count.dim() > 1 or section_count.size(0) > 1:
            num_sections_val = int(torch.clamp((section_count[0] * 5).long() + 3, min=3, max=8).item())
        else:
            num_sections_val = int(torch.clamp((section_count * 5).long() + 3, min=3, max=8).item())
        
        section_headers = []
        section_contents = []
        
        for i in range(num_sections_val):
            # FIX: Expand idx_encoding to match batch size
            idx_encoding = torch.zeros(batch_size, 8, device=z.device)
            idx_encoding[:, i % 8] = 1.0
            
            sec_input = torch.cat([features, idx_encoding], dim=1)
            sec_header = self.section_header_gen(sec_input)
            section_headers.append(sec_header)
            
            content_input = torch.cat([features, sec_header], dim=1)
            content = self.content_gen(content_input)
            section_contents.append(content)
        
        import_table = self.import_gen(features)
        
        return {
            'dos_header': dos_header,
            'pe_header': pe_header,
            'num_sections': torch.tensor(num_sections_val, device=z.device),
            'section_headers': torch.stack(section_headers) if section_headers else torch.zeros(1, 40, device=z.device),
            'section_contents': torch.stack(section_contents) if section_contents else torch.zeros(1, self.config.BODY_DIM, device=z.device),
            'import_table': import_table,
            'features': features
        }


# =============================================================================
# PE ASSEMBLER
# =============================================================================

class PEAssembler:
    """Assembles GAN output into valid PE files"""
    
    COMMON_SECTIONS = [
        b'.text', b'.data', b'.rdata', b'.rsrc',
        b'.reloc', b'.pdata', b'.idata', b'.edata'
    ]
    
    def __init__(self, config=Config()):
        self.config = config
    
    def assemble(self, components: Dict[str, torch.Tensor]) -> bytes:
        """Assemble PE file from components"""
        dos_header = self._tensor_to_bytes(components['dos_header'], 64)
        dos_header = b'MZ' + dos_header[2:]
        dos_header = dos_header[:60] + struct.pack('<I', 64) + dos_header[64:]
        
        # Get num_sections safely
        num_sections_tensor = components['num_sections']
        if isinstance(num_sections_tensor, torch.Tensor):
            if num_sections_tensor.numel() == 1:
                num_sections = int(num_sections_tensor.item())
            else:
                num_sections = int(num_sections_tensor[0].item())
        else:
            num_sections = int(num_sections_tensor)
        
        num_sections = max(3, min(8, num_sections))
        
        pe_sig = b'PE\x00\x00'
        
        machine = 0x8664 if self.config.TARGET_ARCH == "AMD64" else 0x14c
        coff_header = struct.pack('<HHIIIHH',
            machine,
            num_sections,
            0x5D7A3187,
            0, 0,
            240,
            0x22
        )
        
        optional_header = self._build_optional_header(num_sections)
        
        section_headers = b''
        section_data = b''
        raw_ptr = 512
        virtual_addr = 0x1000
        
        for i in range(num_sections):
            # FIX: Bounds checking for section headers/contents
            if i < len(components['section_headers']):
                sec_tensor = components['section_headers'][i]
            else:
                sec_tensor = torch.randn(40)
            
            if i < len(components['section_contents']):
                content_tensor = components['section_contents'][i]
            else:
                content_tensor = None
            
            sec_name = self.COMMON_SECTIONS[i % len(self.COMMON_SECTIONS)]
            
            # FIX: Proper bytes padding
            sec_name_bytes = sec_name.encode('ascii') if isinstance(sec_name, str) else sec_name
            sec_name_padded = sec_name_bytes[:8].ljust(8, b'\x00')
            
            chars = 0x60000020 if i == 0 else (0xC0000040 if i == 1 else 0x40000040)
            
            sec_header = sec_name_padded + struct.pack('<IIIIIIHHI',
                0x1000,
                virtual_addr,
                0x1000,
                raw_ptr,
                0, 0, 0, 0,
                chars
            )
            
            section_headers += sec_header
            
            if content_tensor is not None:
                content = self._tensor_to_bytes(content_tensor, 0x1000)
            else:
                content = bytes([random.randint(0, 255) for _ in range(0x1000)])
            
            section_data += content
            raw_ptr += 0x1000
            virtual_addr += 0x1000
        
        pe_file = dos_header + pe_sig + coff_header + optional_header + section_headers
        
        while len(pe_file) < 512:
            pe_file += b'\x00'
        
        pe_file += section_data
        
        return pe_file
    
    def _tensor_to_bytes(self, tensor: torch.Tensor, size: int) -> bytes:
        """Convert tensor to bytes"""
        arr = ((tensor.detach().cpu().numpy().flatten()[:size] + 1) * 127.5).clip(0, 255).astype(np.uint8)
        if len(arr) < size:
            arr = np.pad(arr, (0, size - len(arr)), mode='constant')
        return arr.tobytes()
    
    def _build_optional_header(self, num_sections: int) -> bytes:
        """Build PE32+ optional header - FIXED VERSION"""
        header = b''
        
        # Standard fields (24 bytes)
        header += struct.pack('<H', 0x20b)        # Magic
        header += struct.pack('<B', 14)           # Major linker
        header += struct.pack('<B', 0)            # Minor linker  
        header += struct.pack('<I', 0x10000)      # Size of code
        header += struct.pack('<I', 0x10000)      # Size of init data
        header += struct.pack('<I', 0)            # Size of uninit data
        header += struct.pack('<I', 0x1000)       # Entry point
        header += struct.pack('<I', 0x1000)       # Base of code
        
        # PE32+ ImageBase (8 bytes, 64-bit)
        header += struct.pack('<Q', 0x140000000)
        
        # Alignment (8 bytes)
        header += struct.pack('<I', 0x1000)       # Section alignment
        header += struct.pack('<I', 0x200)        # File alignment
        
        # Version info (8 bytes)
        header += struct.pack('<H', 6)            # Major OS
        header += struct.pack('<H', 0)            # Minor OS
        header += struct.pack('<H', 0)            # Major image
        header += struct.pack('<H', 0)            # Minor image
        
        # More version (8 bytes)
        header += struct.pack('<H', 6)            # Major subsystem
        header += struct.pack('<H', 0)            # Minor subsystem
        header += struct.pack('<I', 0)            # Win32 version
        
        # Image info (12 bytes)
        header += struct.pack('<I', 0x10000 + num_sections * 0x1000)  # Size of image
        header += struct.pack('<I', 0x400)        # Size of headers
        header += struct.pack('<I', 0)            # Checksum
        
        # Subsystem (4 bytes)
        header += struct.pack('<H', 2)            # Subsystem (GUI)
        header += struct.pack('<H', 0x8160)       # DLL characteristics
        
        # Stack/Heap (32 bytes, all 64-bit)
        header += struct.pack('<Q', 0x100000)     # Stack reserve
        header += struct.pack('<Q', 0x1000)       # Stack commit
        header += struct.pack('<Q', 0x100000)     # Heap reserve
        header += struct.pack('<Q', 0x1000)       # Heap commit
        
        # Final fields (8 bytes)
        header += struct.pack('<I', 0)            # Loader flags
        header += struct.pack('<I', 16)           # Number of data directories
        
        # FIX: Data directories - ONLY ONCE, 16 entries
        for _ in range(16):
            header += struct.pack('<II', 0, 0)    # RVA and Size
        
        return header


# =============================================================================
# VALIDATOR
# =============================================================================

class PEValidator:
    """Validates PE files"""
    
    def __init__(self):
        self.results = []
    
    def validate(self, data: bytes, filename: str = "unknown") -> Dict:
        """Validate PE file"""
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
            return result
        
        has_mz = data[:2] == b'MZ'
        result['checks']['mz_header'] = has_mz
        
        has_pe = False
        pe_offset = 0
        if len(data) >= 64:
            try:
                pe_offset = struct.unpack('<I', data[60:64])[0]
                if pe_offset < len(data) - 4:
                    has_pe = data[pe_offset:pe_offset+4] == b'PE\x00\x00'
            except:
                pass
        result['checks']['pe_signature'] = has_pe
        
        if has_pe and len(data) >= pe_offset + 24:
            coff = data[pe_offset+4:pe_offset+24]
            machine, num_sections = struct.unpack('<HH', coff[:4])
            result['checks']['coff_valid'] = machine in [0x14c, 0x8664, 0xAA64]
        
        if has_pe and len(data) >= pe_offset + 26:
            opt_magic = struct.unpack('<H', data[pe_offset+24:pe_offset+26])[0]
            result['checks']['optional_valid'] = opt_magic in [0x10b, 0x20b]
        
        entropy = 0.0
        for x in range(256):
            p_x = data.count(x) / len(data)
            if p_x > 0:
                entropy -= p_x * math.log2(p_x)
        result['entropy'] = round(entropy, 2)
        
        result['valid_pe'] = all([
            has_mz,
            has_pe,
            result['checks'].get('coff_valid', False),
            result['checks'].get('optional_valid', False)
        ])
        
        self.results.append(result)
        return result
    
    def print_summary(self):
        """Print summary"""
        total = len(self.results)
        valid = sum(1 for r in self.results if r['valid_pe'])
        print(f"\nTotal: {total}, Valid: {valid} ({valid/total*100:.1f}%)")


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="EvoGAN-GP v2.0 Dropper")
    parser.add_argument("--model", required=True, help="Model path")
    parser.add_argument("--count", type=int, default=10, help="Number of samples")
    parser.add_argument("--output", default="./generated", help="Output dir")
    parser.add_argument("--device", default="cpu", help="Device")
    args = parser.parse_args()
    
    device = torch.device(args.device)
    os.makedirs(args.output, exist_ok=True)
    
    # Load model
    state_dict = load_model_windows_safe(args.model, device)
    
    config = Config()
    generator = PEGenerator(config).to(device)
    generator.load_state_dict(state_dict, strict=False)
    generator.eval()
    
    assembler = PEAssembler(config)
    validator = PEValidator()
    
    print(f"[+] Generating {args.count} samples...")
    
    for i in range(args.count):
        noise = torch.randn(1, config.LATENT_DIM, device=device)
        
        with torch.no_grad():
            components = generator(noise)
        
        comp_dict = {k: v[0] if v.dim() > 0 else v for k, v in components.items()}
        pe_data = assembler.assemble(comp_dict)
        
        result = validator.validate(pe_data, f"sample_{i:04d}.exe")
        
        filename = f"{'valid' if result['valid_pe'] else 'invalid'}_{i:04d}.exe"
        output_path = pathlib.Path(args.output) / filename
        output_path.write_bytes(pe_data)
        
        if (i + 1) % 10 == 0:
            print(f"  Generated {i+1}/{args.count}")
    
    validator.print_summary()

if __name__ == "__main__":
    main()