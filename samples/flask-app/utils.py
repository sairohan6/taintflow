import os

UPLOADS_DIR = "/srv/uploads"


def build_path(name):
    return os.path.join(UPLOADS_DIR, name)
