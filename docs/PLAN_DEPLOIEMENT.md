# Plan directeur de déploiement

Distinguer source publique, configuration d'instance privée et distribution publiée. Qualifier les droits, protections, tests, dépendances et version Git avant tout effet. Construire le paquet de publication à partir d'une révision attestée et de paramètres privés autorisés ; comparer la publication au paquet attendu. Aucun déploiement automatique n'est activé par ce document.

Pour une application web, préparer explicitement serveur, environnement, domaine, routage, runtime, secrets hors dépôt, observabilité, sauvegarde et rollback. Pour un plugin sans application web propre, une infrastructure dédiée peut ne pas être applicable.

Conserver preuves de qualification, versions et checkpoints dans leurs autorités. Toute restauration doit être non destructive et contrôlée.
