import os

def read_user_file(filename):
    base_dir = os.path.realpath("uploads")
    file_path = os.path.realpath(os.path.join(base_dir, filename))

    if os.path.commonpath([base_dir, file_path]) != base_dir:
        raise ValueError("Invalid file path")

    with open(file_path, "r") as file:
        return file.read()