import os

def read_user_file(filename):
    file_path = os.path.join("uploads", filename)

    with open(file_path, "r") as file:
        return file.read()