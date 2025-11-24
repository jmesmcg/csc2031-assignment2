from app import create_app
import os

from config import DevelopmentConfig, ProductionConfig

env = os.environ.get("FLASK_ENV", "development")
if env == "production":
    app = create_app(ProductionConfig)
else:
    app = create_app(DevelopmentConfig)

if __name__ == '__main__':
    app.run()