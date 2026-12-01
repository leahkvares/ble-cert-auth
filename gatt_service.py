
from bumble.core import UUID
from bumble.gatt import Service, Characteristic, CharacteristicValue
from bumble.att import ATT_Error, ATT_INSUFFICIENT_AUTHORIZATION_ERROR


SENSOR_SERVICE_UUID = UUID("a1000000-0000-4000-8000-000000000001")
TEMPERATURE_UUID = UUID("a1000000-0000-4000-8000-000000000002")
THRESHOLD_UUID = UUID("a1000000-0000-4000-8000-000000000003")


class SensorService:

    def __init__(self, device, authorize=None):
        self.temperature = b"24.5"
        self.threshold = b"40.0"
        self.authorize = authorize

        self.temperature_characteristic = Characteristic(
            TEMPERATURE_UUID,
            Characteristic.Properties.READ,
            Characteristic.Permissions.READABLE
            | Characteristic.Permissions.READ_REQUIRES_ENCRYPTION,
            CharacteristicValue(read=self.read_temperature)
        )

        self.threshold_characteristic = Characteristic(
            THRESHOLD_UUID,
            Characteristic.Properties.READ
            | Characteristic.Properties.WRITE,
            Characteristic.Permissions.READABLE
            | Characteristic.Permissions.WRITEABLE
            | Characteristic.Permissions.READ_REQUIRES_ENCRYPTION
            | Characteristic.Permissions.WRITE_REQUIRES_ENCRYPTION,
            CharacteristicValue(
                read=self.read_threshold,
                write=self.write_threshold
            )
        )

        self.service = Service(
            SENSOR_SERVICE_UUID,
            [
                self.temperature_characteristic,
                self.threshold_characteristic
            ]
        )

        device.add_service(self.service)

    def check_access(self, connection):
        if self.authorize is not None:
            if not self.authorize(connection):
                raise ATT_Error(
                    ATT_INSUFFICIENT_AUTHORIZATION_ERROR
                )

    def read_temperature(self, connection):
        self.check_access(connection)
        return self.temperature

    def read_threshold(self, connection):
        self.check_access(connection)
        return self.threshold

    def write_threshold(self, connection, value):
        self.check_access(connection)
        self.threshold = value