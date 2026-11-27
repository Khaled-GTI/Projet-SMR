"""
LLM Client Singleton - Partagé pour tous les analyseurs

Fournit un client LLM centralisé avec :
- chargement paresseux (un seul modèle chargé par processus)
- singleton thread-safe
- gestion des erreurs centralisée
- génération sans limite de temps (laisse le modèle terminer sa réponse)
- politique de reprise (max 2 reprises)
- délimiteurs pour contenu non fiable
- logs sans fuites de données sensibles
"""

import concurrent.futures
import multiprocessing
import os
import threading
import time
import logging
import functools
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

from transformers import AutoTokenizer, AutoModelForCausalLM

from config.settings import settings

logger = logging.getLogger(__name__)


class LLMError(Exception):
    """Exception de base pour les erreurs LLM"""
    pass


class LLMModelLoadError(LLMError):
    """Erreur lors du chargement du modèle"""
    pass


class LLMGenerationError(LLMError):
    """Erreur pendant la génération de texte"""
    pass


class LLMConfigError(LLMError):
    """Erreur de configuration"""
    pass


class LLMTokenizationError(LLMError):
    """Erreur pendant la tokenization"""
    pass


class UntrustedContentDelimiter:
    """
    Délimiteurs pour marquer le contenu non fiable (email, pièces jointes, etc.)

    Usage dans les prompts:
        <UNTRUSTED_EMAIL_CONTENT>
        ... contenu de l'email ...
        </UNTRUSTED_EMAIL_CONTENT>

    Le contenu entre ces délimiteurs est traité comme potentiellement malveillant.
    """

    BEGIN_EMAIL = "<UNTRUSTED_EMAIL_CONTENT>"
    END_EMAIL = "</UNTRUSTED_EMAIL_CONTENT>"

    BEGIN_ATTACHMENT = "<UNTRUSTED_ATTACHMENT_CONTENT>"
    END_ATTACHMENT = "</UNTRUSTED_ATTACHMENT_CONTENT>"

    BEGIN_URL = "<UNTRUSTED_URL_CONTENT>"
    END_URL = "</UNTRUSTED_URL_CONTENT>"

    @classmethod
    def wrap_email_content(cls, content: str) -> str:
        """Entourer le contenu d'email de délimiteurs"""
        return f"{cls.BEGIN_EMAIL}\n{content}\n{cls.END_EMAIL}"

    @classmethod
    def wrap_attachment_content(cls, content: str) -> str:
        """Entourer le contenu d'attachement de délimiteurs"""
        return f"{cls.BEGIN_ATTACHMENT}\n{content}\n{cls.END_ATTACHMENT}"

    @classmethod
    def wrap_url_content(cls, content: str) -> str:
        """Entourer le contenu URL de délimiteurs"""
        return f"{cls.BEGIN_URL}\n{content}\n{cls.END_URL}"


@dataclass
class GenerationParams:
    """Paramètres de génération LLM"""
    temperature: float = 0.3
    max_new_tokens: int = 1024
    do_sample: bool = True


class LLMClient:
    """
    Singleton LLM Client

    Charge le modèle une seule fois et le partage entre tous les composants.
    Thread-safe pour l'initialisation et l'inférence.
    """

    _instance: Optional['LLMClient'] = None
    _init_lock = threading.Lock()
    _inference_lock = threading.Lock()

    def __new__(cls) -> 'LLMClient':
        """
        Implémentation du singleton avec verrou pour thread-safety
        """
        if cls._instance is None:
            with cls._init_lock:
                # Double-check après acquisition du verrou
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
                    cls._instance._model = None
                    cls._instance._tokenizer = None
                    cls._instance._model_path = None
        return cls._instance

    def __init__(self):
        """
        Initialisation paresseuse

        Ne charge le modèle que lors du premier appel à generate()
        """
        # L'initialisation est paresseuse, fait en generate()
        pass

    def _ensure_initialized(self) -> None:
        """
        Vérifie et effectue l'initialisation du modèle si nécessaire

        Thread-safe avec verrou.
        """
        if self._initialized:
            return

        with self._init_lock:
            # Double-check après acquisition du verrou
            if self._initialized:
                return

            try:
                self._do_initialize()
                self._initialized = True
            except Exception as e:
                # En cas d'erreur, reset pour permettre une nouvelle tentative
                self._initialized = False
                self._model = None
                self._tokenizer = None
                raise

    def _do_initialize(self) -> None:
        """
        Charge le modèle et le tokenizer

        Doit être appelé avec un verrou déjà acquis.
        """
        model_path = self._get_model_path()

        logger.info(f"Loading LLM model from: {model_path}")

        import torch

        try:
            # Load tokenizer
            self._tokenizer = AutoTokenizer.from_pretrained(
                model_path,
                trust_remote_code=True
            )

            # Set number of threads for CPU
            torch.set_num_threads(multiprocessing.cpu_count())
            logger.info(f"Set torch threads to {multiprocessing.cpu_count()}")

            # Try loading in float32 (~6GB RAM)
            try:
                self._model = AutoModelForCausalLM.from_pretrained(
                    model_path,
                    trust_remote_code=True,
                    device_map="cpu",
                    torch_dtype=torch.float32
                )
                logger.info("Model loaded in float32")
            except MemoryError:
                # Fallback to bfloat16 if float32 fails
                logger.warning("MemoryError loading float32, falling back to bfloat16")
                self._model = AutoModelForCausalLM.from_pretrained(
                    model_path,
                    trust_remote_code=True,
                    device_map="cpu",
                    torch_dtype=torch.bfloat16
                )
                logger.info("Model loaded in bfloat16 (fallback)")

            self._model_path = model_path
            logger.info(f"LLM model loaded successfully from {model_path}")

        except Exception as e:
            logger.error(f"Failed to load LLM model from {model_path}: {str(e)}")
            import traceback
            logger.error(traceback.format_exc())
            raise LLMModelLoadError(f"Failed to load LLM model: {str(e)}")

    def _get_model_path(self) -> str:
        """Obtient le chemin du modèle depuis la configuration"""
        # Default to the new model name
        model_path = settings.LLM_MODEL_PATH

        # Nettoyer la chaîne si elle contient des guillemets ou des préfixes
        if model_path.startswith('LLM_MODEL_PATH='):
            model_path = model_path[len('LLM_MODEL_PATH='):]

        model_path = model_path.strip().strip('"').strip("'")

        if not model_path:
            raise LLMConfigError("LLM_MODEL_PATH is empty in configuration")

        # Handle the new model name Qwen/Qwen2.5-1.5B-Instruct
        if model_path == "Qwen/Qwen2.5-1.5B-Instruct" or model_path == "Qwen/Qwen2.5-4B":
            # Try to download from HuggingFace Hub if not cached
            from huggingface_hub import snapshot_download

            cache_dir = os.path.expanduser("~/.cache/huggingface/hub")
            model_dir = os.path.join(cache_dir, "models--Qwen--Qwen2.5-1.5B-Instruct")

            if not os.path.exists(model_dir):
                logger.info(f"Model not found in cache, downloading Qwen/Qwen2.5-1.5B-Instruct...")
                try:
                    snapshot_download(
                        "Qwen/Qwen2.5-1.5B-Instruct",
                        cache_dir=cache_dir
                    )
                    logger.info("Download completed")
                except Exception as e:
                    logger.error(f"Failed to download model: {str(e)}")
                    raise LLMModelLoadError(f"Model not found in cache and download failed: {str(e)}")

            # Find the actual snapshot directory
            snapshots_dir = os.path.join(model_dir, "snapshots")
            if os.path.exists(snapshots_dir):
                snapshots = os.listdir(snapshots_dir)
                if snapshots:
                    model_path = os.path.join(snapshots_dir, snapshots[0])
                    # Update config with the actual path
                    logger.info(f"Using model path: {model_path}")

        if not os.path.exists(model_path):
            raise LLMModelLoadError(f"Model path does not exist: {model_path}")

        return model_path

    def generate(
        self,
        prompt: str,
        temperature: float = 0.3,
        max_new_tokens: int = 1024
    ) -> str:
        """
        Génère du texte à partir d'un prompt

        Args:
            prompt: Le prompt à envoyer au modèle
            temperature: Température pour l'échantillonnage (0.0 = déterministe, 1.0 = aléatoire)
            max_new_tokens: Nombre maximum de tokens à générer

        Returns:
            Le texte généré par le modèle

        Raises:
            LLMModelLoadError: Si le modèle n'a pas pu être chargé
            LLMGenerationError: Si la génération échoue après les reprises
            LLMTokenizationError: Si la tokenization échoue
        """
        self._ensure_initialized()

        params = GenerationParams(
            temperature=temperature,
            max_new_tokens=max_new_tokens
        )

        return self._generate_with_retry(prompt, params)

    def _generate_with_retry(
        self,
        prompt: str,
        params: GenerationParams
    ) -> str:
        """
        Génère avec politique de reprise (max 2 reprises)

        Args:
            prompt: Le prompt à envoyer
            params: Paramètres de génération

        Returns:
            Le texte généré

        Raises:
            LLMGenerationError: Si toutes les tentatives échouent
        """
        max_retries = 2
        last_error: Optional[Exception] = None

        for attempt in range(max_retries + 1):  # 1 tentative + 2 reprises = 3 tentatives au total
            try:
                return self._do_generate(prompt, params)
            except (LLMModelLoadError, LLMTokenizationError, LLMConfigError):
                # Erreurs permanentes, ne pas retry
                raise
            except Exception as e:
                last_error = e
                logger.warning(
                    f"Generation attempt {attempt + 1} failed: {str(e)}. "
                    f"Retries remaining: {max_retries - attempt}"
                )

                if attempt < max_retries:
                    # Petit délai avant la reprise
                    time.sleep(0.1)
                continue

        # Toutes les tentatives échouées
        raise LLMGenerationError(
            f"Generation failed after {max_retries + 1} attempts. "
            f"Last error: {str(last_error)}"
        )

    def _do_generate(
        self,
        prompt: str,
        params: GenerationParams
    ) -> str:
        """
        Exécute la génération via ThreadPoolExecutor.

        La génération s'exécute sans limite de temps.
        Si une erreur survient, une exception LLMGenerationError est levée.

        Args:
            prompt: Le prompt à envoyer
            params: Paramètres de génération

        Returns:
            Le texte généré

        Raises:
            LLMGenerationError: Si la génération échoue
        """
        # Verrou pour inférence séquentielle si le backend n'est pas thread-safe
        with self._inference_lock:
            return self._do_generate_inner(prompt, params)

    def _do_generate_inner(
        self,
        prompt: str,
        params: GenerationParams
    ) -> str:
        """
        Exécute la génération directement (sans ThreadPoolExecutor).

        La génération s'exécute sans limite de temps.
        Le modèle est chargé une seule fois et partagé via le singleton.

        Args:
            prompt: Le prompt à envoyer
            params: Paramètres de génération

        Returns:
            Le texte généré

        Raises:
            LLMGenerationError: Si la génération échoue
        """
        logger.debug(f"Starting generation with prompt length: {len(prompt) if prompt else 0} chars")
        result = self._do_generate_unsafe_inner(prompt, params)
        logger.debug(f"Generation completed, result length: {len(result) if result else 0} chars")
        return result

    def _count_tokens(self, text: str) -> int:
        """
        Compte le nombre de tokens dans un texte approximativement.
        Utilise une estimation plus prudente pour éviter le débordement de contexte.

        Args:
            text: Le texte à tokeniser

        Returns:
            Nombre approximatif de tokens
        """
        try:
            # Estimation très prudente: 1 token ~= 4 caractères minimum
            # Cela surestime légèrement les tokens pour éviter le débordement
            # Pour du texte français, 1 token ~= 3.5 caractères
            # On utilise 4 pour être prudent avec du texte mélangé
            return max(1, len(text) // 4)
        except Exception:
            return len(text) // 4

    def _do_generate_unsafe_inner(
        self,
        prompt: str,
        params: GenerationParams
    ) -> str:
        """
        Exécute la génération INTERNE (sans verrou).
        Appelée depuis _do_generate_inner dans un thread séparé.

        Args:
            prompt: Le prompt à envoyer
            params: Paramètres de génération

        Returns:
            Le texte généré

        Raises:
            LLMGenerationError: Si la génération échoue
        """
        start_time = time.time()

        try:
            # Split prompt in system and user parts
            # The format is typically: "System message\n\nUser message"
            system_prompt = "You are a helpful and secure email analyzer assistant."
            user_prompt = prompt

            # Try to extract system prompt if present
            if "\n\n" in prompt:
                parts = prompt.split("\n\n", 1)
                if len(parts[0]) > 100:  # Likely system prompt is present
                    system_prompt = parts[0]
                    user_prompt = parts[1]

            # TRONCATURE INTELLIGENTE: réduire max_new_tokens et/ou tronquer le prompt si long
            # Estimer les tokens du user prompt
            user_tokens = self._count_tokens(user_prompt)
            system_tokens = self._count_tokens(system_prompt)

            # Context window max du modèle Qwen2.5-1.5B est 131072
            # On laisse une marge de sécurité: 120000 tokens max
            MAX_CONTEXT_WINDOW = 120000
            safety_buffer = 5000  # Marge de sécurité pour la génération

            # Calculer tokens disponibles pour la sortie
            total_input_tokens = user_tokens + system_tokens
            max_available_for_output = MAX_CONTEXT_WINDOW - total_input_tokens - safety_buffer

            # Ajuster dynamiquement max_new_tokens
            # Si on n'a que 1000 tokens disponibles, on ne peut pas générer 1024 tokens
            adjusted_max_new_tokens = min(params.max_new_tokens, max(64, max_available_for_output - 100))
            adjusted_max_new_tokens = max(64, adjusted_max_new_tokens)  # Min 64 tokens

            logger.debug(
                f"Prompt analysis: system={system_tokens}tok, user={user_tokens}tok, "
                f"available_output={max_available_for_output}tok, using_max_new={adjusted_max_new_tokens}tok"
            )

            # Si la sortie est impossible, lever une erreur claire
            if adjusted_max_new_tokens < 64:
                raise LLMTokenizationError(
                    f"Prompt too long: {total_input_tokens} tokens input, "
                    f"only {max_available_for_output} tokens available for output (min 64 needed)"
                )

            # Tronquer le user_prompt si nécessaire (en caractères, avant tokenization)
            # Pour être sûr de ne pas dépasser, on garde une marge de sécurité
            # Gérer le cas où user_prompt est None
            if user_prompt is None:
                user_prompt = ""
            # Estimation prudente: 1 token ~= 4 caractères min
            # On garde une marge de sécurité de 20%
            max_user_chars_safe = int((MAX_CONTEXT_WINDOW - system_tokens - 1000) // 4 * 0.8)
            if len(user_prompt) > max_user_chars_safe and max_user_chars_safe > 0:
                user_prompt_truncated = user_prompt[:max_user_chars_safe] + "\n... [TRONCATED]"
                logger.warning(f"User prompt truncated from {len(user_prompt)} to {max_user_chars_safe} chars")
                user_prompt = user_prompt_truncated

            # Tokenize
            try:
                messages = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ]

                text = self._tokenizer.apply_chat_template(
                    messages,
                    tokenize=False,
                    add_generation_prompt=True
                )

                model_inputs = self._tokenizer([text], return_tensors="pt").to(self._model.device)
            except Exception as e:
                logger.error(f"Tokenization failed: {str(e)}")
                raise LLMTokenizationError(f"Tokenization failed: {str(e)}")

            # Generate - use adjusted max_new_tokens
            # Génération sans timeout - laisse le modèle terminer sa réponse
            # Paramètres spécifiques pour Qwen2.5-1.5B pour éviter la répétition
            try:
                generated_ids = self._model.generate(
                    **model_inputs,
                    max_new_tokens=adjusted_max_new_tokens,
                    temperature=params.temperature,
                    do_sample=params.do_sample,
                    eos_token_id=self._tokenizer.eos_token_id,
                    pad_token_id=self._tokenizer.pad_token_id if hasattr(self._tokenizer, 'pad_token_id') else self._tokenizer.eos_token_id
                )
            except Exception as e:
                elapsed = time.time() - start_time
                logger.error(f"Model generation failed after {elapsed:.2f}s: {str(e)}")
                raise LLMGenerationError(f"Model generation failed: {str(e)}")

            # Decode response
            try:
                generated_ids = generated_ids[:, model_inputs.input_ids.shape[1]:]
                # Use clean_up_tokenization_spaces=False for BPE tokenizers like Qwen
                response = self._tokenizer.batch_decode(
                    generated_ids,
                    skip_special_tokens=True,
                    clean_up_tokenization_spaces=False
                )[0]
            except Exception as e:
                logger.error(f"Response decoding failed: {str(e)}")
                raise LLMGenerationError(f"Response decoding failed: {str(e)}")

            elapsed = time.time() - start_time

            logger.debug(f"Generation completed in {elapsed:.2f}s, response length: {len(response)} chars")

            # Log detailed generation info for debugging
            eos_token_id = self._tokenizer.eos_token_id if hasattr(self._tokenizer, 'eos_token_id') else None
            pad_token_id = self._tokenizer.pad_token_id if hasattr(self._tokenizer, 'pad_token_id') else None
            generated_tokens = generated_ids.shape[1] if hasattr(generated_ids, 'shape') else 'unknown'
            device = str(self._model.device)

            logger.debug(f"Generation details: tokens={generated_tokens}, eos_token_id={eos_token_id}, pad_token_id={pad_token_id}")
            logger.debug(f"Generation details: max_new_tokens={adjusted_max_new_tokens}, device={device}")
            logger.debug(f"Generation details: raw_response='{response}'")

            return response

        except Exception as e:
            elapsed = time.time() - start_time
            logger.error(f"Generation error after {elapsed:.2f}s: {type(e).__name__}: {str(e)}")
            raise

    def _do_generate_unsafe(
        self,
        prompt: str,
        params: GenerationParams
    ) -> str:
        """
        Exécute la génération (sans verrou, appelée depuis _do_generate).
        MÉTHODE DÉPRÉCIÉE - maintenant utilisée pour fallback.

        Args:
            prompt: Le prompt à envoyer
            params: Paramètres de génération

        Returns:
            Le texte généré

        Raises:
            LLMGenerationError: Si la génération échoue
        """
        return self._do_generate_unsafe_inner(prompt, params)

    def get_model_info(self) -> Dict[str, Any]:
        """
        Retourne des informations sur le modèle chargé

        Returns:
            Dictionnaire avec les informations du modèle
        """
        if not self._initialized:
            return {
                "loaded": False,
                "model_path": None,
                "message": "Model not yet loaded"
            }

        return {
            "loaded": True,
            "model_path": self._model_path,
            "tokenizer_type": type(self._tokenizer).__name__,
            "model_type": type(self._model).__name__
        }

    def reset(self) -> None:
        """
        Réinitialise le client (utile pour les tests)

        Met à None l'instance pour forcer un rechargement.
        """
        with self._init_lock:
            self._initialized = False
            self._model = None
            self._tokenizer = None
            self._model_path = None
            LLMClient._instance = None


def get_llm_client() -> LLMClient:
    """
    Fonction utilitaire pour obtenir l'instance du client LLM

    Returns:
        L'instance singleton du client LLM
    """
    return LLMClient()