class Test:

    def __init__(self):
        pass

    def increment(self, dict, key):

        try:
            dict[key] += 1
        except KeyError:
            dict[key] = 0

    def somemethod(self):

        somedict = {}

        print(somedict)
        self.increment(somedict, 'mybutt')      
        print(somedict)
        self.increment(somedict, 'mybutt')
        print(somedict)


if __name__ == '__main__':

    t = Test()
    t.somemethod()