#
# Authors: Nuno Antunes <nmsa@dei.uc.pt>, João Antunes <jcfa@dei.uc.pt>
#

from python:3.12-alpine3.18

RUN apk update && apk add postgresql-dev gcc python3-dev musl-dev

COPY requirements.txt ./

RUN pip install --no-cache-dir -r requirements.txt

copy . /app

volume ["/app"]

workdir /app

run mkdir -p logs

EXPOSE 5000

CMD ["python", "app.py"]
