from flask import render_template, Blueprint

errors = Blueprint("errors", __name__)

# -------------------------
# 403 Forbidden
# -------------------------
@errors.app_errorhandler(403)
def forbidden(error):
    description = getattr(error, "description", "You do not have permission to access this page.")
    return render_template("error.html", code=403, message=description), 403

# -------------------------
# 404 Not Found
# -------------------------
@errors.app_errorhandler(404)
def page_not_found(error):
    return render_template(
        "error.html",
        code=404,
        message="The page you requested does not exist."
    ), 404

# -------------------------
# 500 Internal Server Error
# -------------------------
@errors.app_errorhandler(500)
def internal_error(error):
    return render_template(
        "error.html",
        code=500,
        message="An internal server error occurred. Please try again later."
    ), 500
