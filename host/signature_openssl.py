"""Find an installed OpenSSL supporting the requested credential signatures."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def installed_candidates(requested):
    if requested != 'openssl':
        return [requested]
    paths = [shutil.which('openssl')]
    paths += [str(Path(directory)/'openssl') for directory in os.get_exec_path()]
    paths += ['/opt/homebrew/opt/openssl@3/bin/openssl',
              '/usr/local/opt/openssl@3/bin/openssl',
              '/opt/homebrew/bin/openssl','/usr/local/bin/openssl',
              str(Path(sys.prefix)/'bin/openssl')]
    candidates = []
    seen = set()
    for path in paths:
        if path and Path(path).is_file():
            identity = str(Path(path).resolve())
            if identity not in seen:
                candidates.append(path)
                seen.add(identity)
    return candidates


def key_algorithm_aliases(inventory, profiles):
    """Preserve the provider's exact spelling; accept no hybrid/legacy substitute."""
    # Descriptive "Name:" text is not necessarily an accepted fetch alias.
    blocks = re.findall(r'\bIDs:\s*(\{[^}]*\}|[^\r\n]+)',inventory)
    if not blocks:
        blocks = re.findall(r'\{([^}]*)\}',inventory)
    tokens = list(dict.fromkeys(re.findall(r'[A-Za-z0-9][A-Za-z0-9_-]*',' '.join(blocks))))
    normalize = lambda value: value.lower().replace('-','').replace('_','')
    result = {}
    for selection in profiles:
        expected = selection.key_algorithm
        matches = [name for name in tokens if normalize(name)==normalize(expected)]
        if not matches:
            raise ValueError('No key-generation implementation advertised for '+selection.name)
        result[selection.name] = next((name for name in matches if name.lower()==expected.lower()),matches[0])
    return result


def resolve_key_algorithms(openssl, profiles):
    result = subprocess.run([openssl,'list','-public-key-algorithms'],capture_output=True,
                            text=True,errors='replace',timeout=15)
    if result.returncode:
        raise ValueError('Cannot query existing OpenSSL key-generation implementations')
    return key_algorithm_aliases(result.stdout, profiles)


def select_openssl(requested, profiles, fixed_toolchain=False):
    """Probe capabilities only; never generate keys, install software or use devices."""
    diagnostics = []
    for candidate in ([requested] if fixed_toolchain else installed_candidates(requested)):
        executable = shutil.which(candidate)
        if not executable:
            diagnostics.append(candidate+': executable not found')
            continue
        def probe(*arguments):
            result = subprocess.run([executable,*arguments],capture_output=True,text=True,
                                    errors='replace',timeout=15)
            return result.returncode,result.stdout+'\n'+result.stderr
        try:
            status, version = probe('version')
            version = version.strip()
            if status or not version.startswith('OpenSSL '):
                diagnostics.append(candidate+': '+(version or 'not OpenSSL'))
                continue
            _, help_text = probe('pkeyutl','-help')
            if not all(option in help_text for option in ('-rawin','-digest')):
                diagnostics.append(candidate+': '+version+'; pkeyutl lacks -rawin/-digest')
                continue
            status, inventory = probe('list','-signature-algorithms')
            tokens = {word.lower().replace('-','').replace('_','')
                      for word in re.findall(r'[A-Za-z0-9][A-Za-z0-9_-]*',inventory)}
            missing = [p.name for p in profiles if
                       ('ecdsa' if p.curve else p.key_algorithm.lower().replace('-','')) not in tokens]
            if status or missing:
                diagnostics.append(candidate+': '+version+'; unavailable signatures: '+
                                   (', '.join(missing) if missing else 'inventory command unsupported'))
                continue
            # Signature aliases alone do not prove that genpkey accepts the
            # canonical spelling. Resolve actual provider key-management names.
            resolve_key_algorithms(executable, profiles)
            print('  Credential OpenSSL: '+executable+' ('+version+')')
            return executable
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            diagnostics.append(candidate+': '+str(exc))
    guidance = ('The existing image toolchain was preserved. Select signatures it supports; no alternative OpenSSL was tried.'
                if fixed_toolchain else
                'Install a compatible OpenSSL or supply --openssl /absolute/path/to/openssl.')
    raise ValueError('No compatible OpenSSL for the requested signatures.\n  '+
                     '\n  '.join(diagnostics or ['No installed candidate found'])+
                     '\n  '+guidance+
                     '\n  No keys or output directory were created by this capability check.')
