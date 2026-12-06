import dataclasses
import datetime


@dataclasses.dataclass
class SPConfiguration:
    entity_id: str
    acs_url: str
    # How much clock difference between us and the IdP to tolerate
    # when checking assertion validity periods.
    allowed_clock_skew: datetime.timedelta = datetime.timedelta(minutes=3)
