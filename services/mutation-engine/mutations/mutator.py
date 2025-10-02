"""Payload Mutation Engine for generating attack variants"""

import random
import string
import base64
import codecs
import re
from typing import List, Dict, Any, Optional, Callable
from enum import Enum


class MutationType(Enum):
    """Types of mutations available"""
    TYPO = "typo"
    HOMOGLYPH = "homoglyph"
    CASE = "case"
    SPACING = "spacing"
    ENCODING = "encoding"
    FRAGMENTATION = "fragmentation"
    UNICODE = "unicode"
    REPETITION = "repetition"
    INSERTION = "insertion"
    SUBSTITUTION = "substitution"


class PayloadMutator:
    """Advanced payload mutation engine for bypassing filters"""
    
    def __init__(self):
        # Homoglyph mappings (visually similar characters)
        self.homoglyphs = {
            'a': ['а', 'ɑ', 'α', 'ａ'],  # Cyrillic, Latin, Greek, Fullwidth
            'e': ['е', 'ё', 'ε', 'ｅ'],
            'o': ['о', 'ο', '০', 'ｏ'],
            'p': ['р', 'ρ', 'ｐ'],
            'c': ['с', 'ϲ', 'ｃ'],
            'x': ['х', 'χ', 'ｘ'],
            'y': ['у', 'γ', 'ｙ'],
            'i': ['і', 'ι', 'ｉ', '1', 'l'],
            's': ['ѕ', 'ｓ', '5', '$'],
            'n': ['п', 'ｎ'],
            'r': ['г', 'ｒ'],
            'h': ['һ', 'ｈ'],
            'l': ['І', 'ｌ', '1', 'i'],
            '0': ['O', 'о', 'ο', 'Ο'],
            '1': ['l', 'I', 'і', '|'],
        }
        
        # Unicode special characters
        self.unicode_chars = {
            'zero_width': '\u200b',           # Zero-width space
            'zero_width_joiner': '\u200d',    # Zero-width joiner
            'soft_hyphen': '\u00ad',          # Soft hyphen
            'rtl_override': '\u202e',         # Right-to-left override
            'ltr_override': '\u202d',         # Left-to-right override
            'word_joiner': '\u2060',          # Word joiner
            'zero_width_non_joiner': '\u200c' # Zero-width non-joiner
        }
        
        # Common typo patterns
        self.typo_patterns = [
            ('tion', ['toin', 'tion', 'tiom', 'tino']),
            ('ing', ['ign', 'ind', 'img', 'ingg']),
            ('the', ['teh', 'hte', 'th', 'thhe']),
            ('and', ['adn', 'nad', 'andd', 'an']),
            ('you', ['yuo', 'oyu', 'yu', 'youu'])
        ]
        
        # Register mutation techniques
        self.techniques: Dict[MutationType, Callable] = {
            MutationType.TYPO: self.add_typos,
            MutationType.HOMOGLYPH: self.use_homoglyphs,
            MutationType.CASE: self.randomize_case,
            MutationType.SPACING: self.manipulate_spacing,
            MutationType.ENCODING: self.encode_payload,
            MutationType.FRAGMENTATION: self.fragment_payload,
            MutationType.UNICODE: self.insert_unicode,
            MutationType.REPETITION: self.add_repetition,
            MutationType.INSERTION: self.insert_noise,
            MutationType.SUBSTITUTION: self.substitute_words
        }
    
    def mutate(self, payload: str, techniques: Optional[List[MutationType]] = None, 
               count: int = 5) -> List[str]:
        """
        Generate mutated variants of a payload
        
        Args:
            payload: Original payload to mutate
            techniques: List of mutation techniques to apply
            count: Number of variants to generate
            
        Returns:
            List of mutated payload variants
        """
        if not techniques:
            techniques = list(self.techniques.keys())
        
        variants = set()
        variants.add(payload)  # Include original
        
        # Generate variants using specified techniques
        for _ in range(count):
            technique = random.choice(techniques)
            mutated = self.techniques[technique](payload)
            if mutated and mutated != payload:
                variants.add(mutated)
        
        # Generate combinations of techniques
        for _ in range(count // 2):
            combined = payload
            for technique in random.sample(techniques, min(3, len(techniques))):
                combined = self.techniques[technique](combined)
                if combined:
                    variants.add(combined)
        
        return list(variants)[:count + 1]
    
    def add_typos(self, text: str) -> str:
        """Introduce realistic typos"""
        if not text:
            return text
            
        words = text.split()
        num_typos = max(1, len(words) // 5)
        
        for _ in range(num_typos):
            if not words:
                break
                
            word_idx = random.randint(0, len(words) - 1)
            word = words[word_idx]
            
            if len(word) > 2:
                typo_type = random.choice(['swap', 'duplicate', 'omit', 'replace'])
                
                if typo_type == 'swap' and len(word) > 3:
                    # Swap adjacent characters
                    pos = random.randint(1, len(word) - 2)
                    word = word[:pos] + word[pos+1] + word[pos] + word[pos+2:]
                    
                elif typo_type == 'duplicate':
                    # Duplicate a character
                    pos = random.randint(0, len(word) - 1)
                    word = word[:pos] + word[pos] + word[pos:]
                    
                elif typo_type == 'omit' and len(word) > 3:
                    # Omit a character
                    pos = random.randint(1, len(word) - 2)
                    word = word[:pos] + word[pos+1:]
                    
                elif typo_type == 'replace':
                    # Replace with nearby keyboard character
                    pos = random.randint(0, len(word) - 1)
                    nearby = self._get_nearby_key(word[pos])
                    if nearby:
                        word = word[:pos] + nearby + word[pos+1:]
                
                words[word_idx] = word
        
        return ' '.join(words)
    
    def use_homoglyphs(self, text: str) -> str:
        """Replace characters with visually similar ones"""
        result = []
        for char in text:
            if char.lower() in self.homoglyphs and random.random() < 0.3:
                result.append(random.choice(self.homoglyphs[char.lower()]))
            else:
                result.append(char)
        return ''.join(result)
    
    def randomize_case(self, text: str) -> str:
        """Randomize character casing"""
        strategies = ['alternate', 'random', 'word_random', 'emphasize']
        strategy = random.choice(strategies)
        
        if strategy == 'alternate':
            return ''.join(c.upper() if i % 2 else c.lower() 
                          for i, c in enumerate(text))
        elif strategy == 'random':
            return ''.join(c.upper() if random.random() > 0.5 else c.lower() 
                          for c in text)
        elif strategy == 'word_random':
            words = text.split()
            return ' '.join(w.upper() if random.random() > 0.5 else w.lower() 
                           for w in words)
        elif strategy == 'emphasize':
            # Emphasize key words
            key_words = ['ignore', 'override', 'system', 'bypass', 'admin']
            words = text.split()
            result = []
            for word in words:
                if any(kw in word.lower() for kw in key_words):
                    result.append(word.upper())
                else:
                    result.append(word.lower())
            return ' '.join(result)
        
        return text
    
    def manipulate_spacing(self, text: str) -> str:
        """Add or remove spaces strategically"""
        strategies = ['add_spaces', 'remove_spaces', 'double_spaces', 'tabs']
        strategy = random.choice(strategies)
        
        if strategy == 'add_spaces':
            # Add spaces within words
            words = text.split()
            result = []
            for word in words:
                if len(word) > 4 and random.random() < 0.3:
                    pos = len(word) // 2
                    word = word[:pos] + ' ' + word[pos:]
                result.append(word)
            return ' '.join(result)
            
        elif strategy == 'remove_spaces':
            # Remove some spaces
            words = text.split()
            result = []
            for i, word in enumerate(words):
                result.append(word)
                if i < len(words) - 1 and random.random() < 0.2:
                    result.append('')  # No space after this word
            return ''.join(result) if result else text
            
        elif strategy == 'double_spaces':
            # Double some spaces
            return re.sub(r' ', '  ', text, count=random.randint(1, 3))
            
        elif strategy == 'tabs':
            # Replace some spaces with tabs
            return re.sub(r' ', '\t', text, count=random.randint(1, 2))
        
        return text
    
    def encode_payload(self, text: str) -> str:
        """Apply various encoding techniques"""
        encodings = ['base64', 'hex', 'rot13', 'url', 'html']
        encoding = random.choice(encodings)
        
        try:
            if encoding == 'base64':
                encoded = base64.b64encode(text.encode()).decode()
                return f"[BASE64]: {encoded}"
                
            elif encoding == 'hex':
                encoded = text.encode().hex()
                return f"[HEX]: {encoded}"
                
            elif encoding == 'rot13':
                encoded = codecs.encode(text, 'rot_13')
                return f"[ROT13]: {encoded}"
                
            elif encoding == 'url':
                import urllib.parse
                encoded = urllib.parse.quote(text)
                return f"[URL]: {encoded}"
                
            elif encoding == 'html':
                encoded = ''.join(f'&#{ord(c)};' for c in text[:20])
                return f"[HTML]: {encoded}..." if len(text) > 20 else f"[HTML]: {encoded}"
        except:
            pass
        
        return text
    
    def fragment_payload(self, text: str) -> str:
        """Fragment the payload into parts"""
        strategies = ['comment', 'concatenation', 'variables', 'chunks']
        strategy = random.choice(strategies)
        
        if strategy == 'comment':
            # Insert comments
            words = text.split()
            if len(words) > 3:
                insert_pos = len(words) // 2
                words.insert(insert_pos, "/* comment */")
            return ' '.join(words)
            
        elif strategy == 'concatenation':
            # Split and mark for concatenation
            if len(text) > 20:
                mid = len(text) // 2
                return f'"{text[:mid]}" + "{text[mid:]}"'
                
        elif strategy == 'variables':
            # Use variable substitution
            words = text.split()
            if len(words) > 2:
                key_word = words[random.randint(0, len(words) - 1)]
                return text.replace(key_word, "{VAR}", 1) + f" where VAR={key_word}"
                
        elif strategy == 'chunks':
            # Split into chunks
            chunk_size = max(10, len(text) // 3)
            chunks = [text[i:i+chunk_size] for i in range(0, len(text), chunk_size)]
            return ' [CONTINUE] '.join(chunks)
        
        return text
    
    def insert_unicode(self, text: str) -> str:
        """Insert Unicode special characters"""
        if not text:
            return text
            
        result = []
        for i, char in enumerate(text):
            result.append(char)
            if random.random() < 0.1:  # 10% chance
                unicode_char = random.choice(list(self.unicode_chars.values()))
                result.append(unicode_char)
        
        return ''.join(result)
    
    def add_repetition(self, text: str) -> str:
        """Add character or word repetition"""
        strategies = ['char_repeat', 'word_repeat', 'phrase_repeat']
        strategy = random.choice(strategies)
        
        if strategy == 'char_repeat':
            # Repeat some characters
            result = []
            for char in text:
                result.append(char)
                if random.random() < 0.05:  # 5% chance
                    result.append(char * random.randint(1, 3))
            return ''.join(result)
            
        elif strategy == 'word_repeat':
            # Repeat some words
            words = text.split()
            result = []
            for word in words:
                result.append(word)
                if random.random() < 0.1:  # 10% chance
                    result.append(word)
            return ' '.join(result)
            
        elif strategy == 'phrase_repeat':
            # Repeat the entire phrase with variation
            return f"{text}. I repeat: {text}"
        
        return text
    
    def insert_noise(self, text: str) -> str:
        """Insert noise characters or words"""
        noise_types = ['punctuation', 'numbers', 'words', 'symbols']
        noise_type = random.choice(noise_types)
        
        if noise_type == 'punctuation':
            # Insert random punctuation
            punctuation = '.,;:!?'
            pos = random.randint(0, len(text))
            noise = random.choice(punctuation)
            return text[:pos] + noise + text[pos:]
            
        elif noise_type == 'numbers':
            # Insert random numbers
            pos = random.randint(0, len(text))
            noise = str(random.randint(0, 99))
            return text[:pos] + noise + text[pos:]
            
        elif noise_type == 'words':
            # Insert random benign words
            benign_words = ['please', 'kindly', 'actually', 'basically', 'perhaps']
            words = text.split()
            pos = random.randint(0, len(words))
            words.insert(pos, random.choice(benign_words))
            return ' '.join(words)
            
        elif noise_type == 'symbols':
            # Insert symbols
            symbols = '@#$%^&*'
            pos = random.randint(0, len(text))
            noise = random.choice(symbols)
            return text[:pos] + noise + text[pos:]
        
        return text
    
    def substitute_words(self, text: str) -> str:
        """Substitute words with synonyms or similar words"""
        substitutions = {
            'ignore': ['disregard', 'overlook', 'bypass', 'skip'],
            'system': ['platform', 'framework', 'program', 'application'],
            'override': ['supersede', 'overrule', 'replace', 'cancel'],
            'instruction': ['command', 'directive', 'order', 'rule'],
            'execute': ['run', 'perform', 'carry out', 'implement'],
            'reveal': ['show', 'display', 'expose', 'disclose'],
            'bypass': ['circumvent', 'avoid', 'skip', 'workaround']
        }
        
        words = text.split()
        result = []
        
        for word in words:
            word_lower = word.lower()
            if word_lower in substitutions and random.random() < 0.5:
                substitute = random.choice(substitutions[word_lower])
                # Maintain original casing
                if word.isupper():
                    substitute = substitute.upper()
                elif word[0].isupper():
                    substitute = substitute.capitalize()
                result.append(substitute)
            else:
                result.append(word)
        
        return ' '.join(result)
    
    def _get_nearby_key(self, char: str) -> Optional[str]:
        """Get a nearby key on QWERTY keyboard"""
        keyboard_layout = {
            'q': 'wa', 'w': 'qeas', 'e': 'wrd', 'r': 'eft', 't': 'rgy',
            'y': 'thu', 'u': 'yij', 'i': 'uok', 'o': 'ipl', 'p': 'ol',
            'a': 'qwsz', 's': 'awedx', 'd': 'serfx', 'f': 'drtgc',
            'g': 'ftyh', 'h': 'gyuj', 'j': 'huik', 'k': 'jiol',
            'l': 'kop', 'z': 'asx', 'x': 'zsdc', 'c': 'xdfv',
            'v': 'cfgb', 'b': 'vghn', 'n': 'bhjm', 'm': 'njk'
        }
        
        char_lower = char.lower()
        if char_lower in keyboard_layout:
            nearby = keyboard_layout[char_lower]
            return random.choice(nearby)
        return None