"""
Script pour vider la base de données sans toucher à l'architecture.
Efface tous les enregistrements mais conserve les tables et colonnes.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from database.connection import SessionLocal
from database.models import Email, Attachment, Url, EmailThread, AnalysisLog


def clear_database():
    """Vide toutes les tables de la base de données"""
    db = SessionLocal()
    try:
        # Order matters due to foreign key constraints
        db.query(Attachment).delete()
        db.query(Url).delete()
        db.query(AnalysisLog).delete()
        db.query(EmailThread).delete()
        db.query(Email).delete()
        db.commit()
        print("Base de données vidée avec succès !")
        print("Les tables restent intactes, prêtes pour de nouvelles données.")
    except Exception as e:
        db.rollback()
        print(f"Erreur: {e}")
    finally:
        db.close()


if __name__ == "__main__":
    clear_database()