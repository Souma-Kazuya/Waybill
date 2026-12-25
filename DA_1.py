SUBJECTS = ["M3", "AI", "DS", "P.E", "MDM"]

# Your table divides the total by 3 (not 5). Change to len(SUBJECTS) for a per-subject average.
AVERAGE_DIVISOR = 3

# Marks are listed in the same order as SUBJECTS
students = {
    "Student 1": [47, 47, 47, 47, 47],
    "Student 2": [37, 37, 37, 37, 37],
    "Student 3": [46, 46, 46, 46, 46],
    "Student 4": [28, 28, 28, 28, 28],
    "Student 5": [43, 43, 43, 43, 43],
    "Student 6": [35.1, 35.1, 35.1, 35.1, 35.1],
    "Student 7": [33.4, 33.4, 33.4, 33.4, 33.4],
    "Student 8": [31.7, 31.7, 31.7, 31.7, 31.7],
    "Student 9": [30, 30, 30, 30, 30],
    "Student 10": [28.3, 28.3, 28.3, 28.3, 28.3],
    "Student 11": [26.6, 26.6, 26.6, 26.6, 26.6],
}

header = f"{'Sr.no':<7}{'Student Name':<14}"
header += "".join(f"{subject:>7}" for subject in SUBJECTS)
header += f"{'Total':>9}{'Average':>10}"
print(header)
print("-" * len(header))

for number, (name, marks) in enumerate(students.items(), start=1):
    total = sum(marks)
    average = total / AVERAGE_DIVISOR
    row = f"{number:<7}{name:<14}"
    row += "".join(f"{mark:>7g}" for mark in marks)
    row += f"{total:>9g}{average:>10.2f}"
    print(row)