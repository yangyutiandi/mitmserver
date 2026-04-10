from util import bytes_to_str


class Mitmmail:
    name = "mail"
    def __init__(self):
        self.client = None

    def process_client(self, data, conn=None):
        show = bytes_to_str(data)
        return show, data

    def process_server(self, data, conn=None):
        show = bytes_to_str(data)
        return show, data